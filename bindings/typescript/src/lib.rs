#![forbid(unsafe_code)]
#![deny(clippy::all)]

mod bfs;
mod report;
mod rules;
mod runtime;
mod smt;
mod types;

use std::cell::Cell;

use napi::{Env, Error, Result, Status};
use napi_derive::napi;
use spectre::__private::select_weighted_event;
use spectre::concurrency::check_lock_order as spectre_check_lock_order;
use spectre::graph::{DEFAULT_MAX_STATES as DEFAULT_GRAPH_MAX_STATES, PhaseGraph};
use spectre::system::{Network as SpectreNetwork, SystemEventKind};
use spectre::verify::engine::{
    verify as spectre_verify_from_seeds, verify_with_key as spectre_verify_from_seeds_with_key,
};
use spectre::verify::{
    DEFAULT_AUTO_MAX_STATES, DEFAULT_FUZZ_ITERATIONS, DEFAULT_FUZZ_MAX_STEPS, DEFAULT_FUZZ_SEED,
    LintWarning, VerifyConfig, VerifyReport as SpectreVerifyReport,
};
use spectre::{HasPhase, Machine};

use bfs::run_batched_bfs;
use report::finalize_verify_result;
use rules::build_ruleset;
use runtime::{
    RUNTIME, Runtime, RuntimeGuard, call_classify_event, call_describe, call_events,
    call_is_terminal, call_phase, call_resource_fn, call_state_key, call_transition,
    take_runtime_error,
};
use types::{
    JsGraphOptions, JsLockOrderOptions, JsLockOrderResult, JsPhaseGraph, JsPhaseGraphEdge,
    JsVerifyOptions, JsVerifyReport,
};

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
                    .map(|mut fuzz_report| {
                        let mut merged_phases = bfs_report.reached_phases;
                        for p in fuzz_report.reached_phases {
                            if !merged_phases.contains(&p) {
                                merged_phases.push(p);
                            }
                        }
                        let max_branching = bfs_report.max_branching.max(fuzz_report.max_branching);
                        if bfs_report.max_branching > fuzz_report.max_branching
                            && let Some(bfs_hb) = bfs_report
                                .lints
                                .into_iter()
                                .find(|w| w.rule == "high_branching")
                        {
                            if let Some(existing) = fuzz_report
                                .lints
                                .iter_mut()
                                .find(|w| w.rule == "high_branching")
                            {
                                *existing = bfs_hb;
                            } else {
                                fuzz_report.lints.push(bfs_hb);
                            }
                        }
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
                        combined.states_explored =
                            bfs_report.states_explored + fuzz_report.states_explored;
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
                        combined.lints = fuzz_report.lints;
                        combined
                    })
                    .map_err(|mut violation| {
                        let mut merged_phases = bfs_phases;
                        for p in &violation.reached_phases {
                            if !merged_phases.contains(p) {
                                merged_phases.push(*p);
                            }
                        }
                        violation.states_explored += bfs_report.states_explored;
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
