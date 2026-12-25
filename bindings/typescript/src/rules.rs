//! Translation of JS rule entries into a native [`RuleSet`].

use std::collections::HashSet;

use napi::{Error, JsFunction, Result, Status};
use spectre::verify::RuleSet;

use crate::runtime::{
    call_assumption, call_can_always_reach, call_count_transitions, call_effect_allowed,
    call_effect_pred, call_invariant, call_post, call_pre, call_track_max,
};
use crate::types::{
    JsEffectRequiresEntry, JsPhaseRuleEntry, JsPostRuleEntry, JsRuleEntry, JsTransitionRuleEntry,
};
use crate::{JsEffect, JsEvent, JsMachine, JsPhase, JsState};

pub(crate) struct RuleCallbacks {
    pub(crate) assumptions: Vec<JsFunction>,
    pub(crate) invariants: Vec<JsFunction>,
    pub(crate) pre: Vec<JsFunction>,
    pub(crate) post: Vec<JsFunction>,
    pub(crate) effect_preds: Vec<JsFunction>,
    pub(crate) effect_allowed: Vec<JsFunction>,
    pub(crate) can_always_reach: Vec<JsFunction>,
    pub(crate) count_transitions: Vec<JsFunction>,
    pub(crate) track_max: Vec<JsFunction>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_ruleset(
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
