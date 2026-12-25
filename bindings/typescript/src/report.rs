//! Conversion of native verification results into JS report objects.

use std::collections::HashMap;

use napi::{Env, Result};
use spectre::verify::{LintWarning, TraceStep, VerifyReport as SpectreVerifyReport, ViolationKind};

use crate::runtime::{call_transition, eval_rule_result, take_runtime_error};
use crate::types::{JsLintWarning, JsRuleEntry, JsTraceStep, JsVerifyReport, JsViolation};
use crate::{JsEvent, JsMachine, JsPhase, JsState};

pub(crate) fn build_trace_steps_js(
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

fn kind_to_string(kind: ViolationKind) -> String {
    match kind {
        ViolationKind::Invariant => "invariant".to_owned(),
        ViolationKind::PreCondition => "pre".to_owned(),
        ViolationKind::PostCondition => "post".to_owned(),
        ViolationKind::Liveness => "liveness".to_owned(),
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

pub(crate) fn finalize_verify_result(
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
