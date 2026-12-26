//! Core Layer 0 verification primitives on [`RuleSet`].
//!
//! # Architecture
//!
//! - **Core (`primitives`)**: Minimal Layer 0 verification primitives on [`RuleSet`]:
//!   [`RuleSet::assume`], [`RuleSet::invariant`], [`RuleSet::pre`],
//!   [`RuleSet::post`], [`RuleSet::post_accepted`], [`RuleSet::can_always_reach`],
//!   [`RuleSet::count_transitions`], [`RuleSet::track_max`], and [`RuleSet::lint`].
//! - **Utilities (`crate::util`)**: Layer 1 derived helpers (`never`, `in_phase`,
//!   `forbid_phase`, `on_enter`, `on_exit`, `on_transition`,
//!   `allow_phase_transitions`, `forbid_transition`, `no_effects_in`,
//!   `forbid_effect_in`, `effect_requires`, `terminal_immutable`,
//!   `can_always_reach_terminal`) and built-in graph diagnostic lints
//!   (`require_phases`, `warn_dead_ends`, `warn_vacuous_rules`,
//!   `warn_high_branching`, `warn_dead_events`), implemented on [`RuleSet`] from
//!   `crate::util` to preserve fluent chaining without leaking utility code into core.

mod primitives;

use core::fmt;
use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::{HasPhase, Machine, MachinePhase};

use super::engine::fxhash::FxHashMap;
use super::report::{
    LintWarning, PhaseRuleScope, ProofScope, TraceStep, VerifyReport, Violation, ViolationKind,
};
use super::{DEFAULT_AUTO_MAX_STATES, Mode, VerifyConfig};

/// Returns `Ok(())` when `cond` is true, or `Err(msg)` otherwise.
#[inline]
pub fn ensure<E>(cond: bool, msg: E) -> Result<(), E> {
    if cond { Ok(()) } else { Err(msg) }
}

/// Outcome returned by a [`RuleSet`] invariant, pre-condition, or post-condition closure.
///
/// Implemented for:
/// - `bool`: `true` passes; `false` fails using the rule name as the violation message.
/// - `Result<(), E>` where `E: Into<String>` (including `Result<(), &'static str>` and
///   `Result<(), String>`): preserves custom failure messages.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a valid `RuleOutcome`",
    label = "rule closures must return `bool` or `Result<(), E>` where `E: Into<String>`",
    note = "return `true`/`false` or `Ok(())`/`Err(\"reason\")` from your invariant, pre-condition, or post-condition closure"
)]
pub trait RuleOutcome {
    /// Convert this outcome into `Result<(), String>`, falling back to `rule_name` when
    /// `self` does not carry its own error message.
    fn into_rule_result(self, rule_name: &str) -> Result<(), String>;
}

impl RuleOutcome for bool {
    #[inline]
    fn into_rule_result(self, rule_name: &str) -> Result<(), String> {
        if self {
            Ok(())
        } else {
            Err(rule_name.to_owned())
        }
    }
}

impl<E: Into<String>> RuleOutcome for Result<(), E> {
    #[inline]
    fn into_rule_result(self, _rule_name: &str) -> Result<(), String> {
        self.map_err(Into::into)
    }
}

/// Boxed closure type for a state invariant check.
pub(crate) type InvariantFn<M> =
    Box<dyn Fn(&<M as Machine>::State) -> Result<(), String> + Send + Sync>;

/// Boxed closure type for a transition assumption predicate.
pub(crate) type AssumptionFn<M> =
    Box<dyn Fn(&<M as Machine>::State, &<M as Machine>::Event) -> bool + Send + Sync>;

/// Boxed closure type for a transition pre-condition check.
pub(crate) type PreConditionFn<M> =
    Box<dyn Fn(&<M as Machine>::State, &<M as Machine>::Event) -> Result<(), String> + Send + Sync>;

/// Boxed closure type for a transition post-condition check.
pub(crate) type PostConditionFn<M> = Box<
    dyn Fn(
            &<M as Machine>::State,
            &<M as Machine>::Event,
            &<M as Machine>::State,
            &[<M as Machine>::Effect],
        ) -> Result<(), String>
        + Send
        + Sync,
>;

/// Boxed closure type for a generalized reachability target predicate.
pub(crate) type ReachabilityTargetFn<M> = Box<dyn Fn(&<M as Machine>::State) -> bool + Send + Sync>;

/// Boxed closure type for a transition counter predicate.
pub(crate) type TransitionCounterFn<M> = Box<
    dyn Fn(
            &<M as Machine>::State,
            &<M as Machine>::Event,
            &<M as Machine>::State,
            &[<M as Machine>::Effect],
        ) -> bool
        + Send
        + Sync,
>;

/// Boxed closure type for a state maximum metric extractor.
pub(crate) type StateMetricFn<M> = Box<dyn Fn(&<M as Machine>::State) -> u64 + Send + Sync>;

/// Boxed closure type for a post-verification lint hook.
pub(crate) type LintFn<M> = Box<dyn Fn(&VerifyReport<M>) -> Result<(), String> + Send + Sync>;

/// Output of a single machine transition: `(next_state, effects)`.
pub(crate) type StepOutput<M> = (<M as Machine>::State, Vec<<M as Machine>::Effect>);

/// State invariant that must hold for every reachable state.
pub(crate) struct Invariant<M: Machine> {
    pub(crate) name: Cow<'static, str>,
    pub(crate) check: InvariantFn<M>,
    pub(crate) phase_scoped: bool,
}

/// Assumption restricting the explored `(state, event)` input space.
pub(crate) struct Assumption<M: Machine> {
    pub(crate) name: Cow<'static, str>,
    pub(crate) check: AssumptionFn<M>,
}

/// Pre-condition checked before a transition is executed.
pub(crate) struct PreCondition<M: Machine> {
    pub(crate) name: Cow<'static, str>,
    pub(crate) check: PreConditionFn<M>,
}

/// Post-condition checked after a transition produces `(next_state, effects)`.
pub(crate) struct PostCondition<M: Machine> {
    pub(crate) name: Cow<'static, str>,
    pub(crate) check: PostConditionFn<M>,
    pub(crate) accepted_only: bool,
    pub(crate) phase_scoped: bool,
}

/// Advisory lint hook evaluated on a passing [`VerifyReport`].
pub(crate) struct LintRule<M: Machine> {
    pub(crate) name: Cow<'static, str>,
    pub(crate) check: LintFn<M>,
}

/// Boxed closure type for formatting an event key for dead-event tracking.
pub(crate) type EventFormatter<M> = Box<dyn Fn(&<M as Machine>::Event) -> String + Send + Sync>;

/// Trigger condition for a phase-scoped utility rule, evaluated per-run for
/// thread-safe vacuous-rule detection without mutating [`RuleSet`].
pub(crate) enum PhaseRuleTrigger<P> {
    InPhase(P),
    OnEnter(P),
    OnExit(P),
    OnTransition(P, P),
}

/// Run-scoped diagnostic accumulators returned by verification engines so
/// sharing `&RuleSet` across concurrent threads has zero cross-run interference.
#[derive(Default)]
pub(crate) struct RunDiagnostics {
    pub(crate) phase_rule_hits: Vec<bool>,
    pub(crate) dead_events: FxHashMap<String, bool>,
}

impl RunDiagnostics {
    pub(crate) fn merge(&mut self, other: Self) {
        if self.phase_rule_hits.len() < other.phase_rule_hits.len() {
            self.phase_rule_hits
                .resize(other.phase_rule_hits.len(), false);
        }
        for (dst, src) in self.phase_rule_hits.iter_mut().zip(other.phase_rule_hits) {
            *dst |= src;
        }
        for (key, active) in other.dead_events {
            self.dead_events
                .entry(key)
                .and_modify(|was_active| *was_active |= active)
                .or_insert(active);
        }
    }
}

/// Collection of invariants, pre-conditions, post-conditions, reachability properties,
/// stat trackers, and lint hooks for a [`Machine`].
///
/// Rule closures are `Send + Sync`, so the same `RuleSet` works with both
/// single-threaded [`super::Proof::verify`] and multi-threaded [`super::Proof::verify_parallel`].
///
/// # Example
///
/// ```
/// use spectre::{HasPhase, Machine};
/// use spectre::verify::RuleSet;
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// struct Balance(i32);
///
/// impl HasPhase for Balance {
///     type Phase = bool;
///     fn phase(&self) -> bool { self.0 > 0 }
/// }
///
/// struct Wallet;
/// impl Machine for Wallet {
///     type State = Balance;
///     type Event = i32;
///     type Effect = ();
///     type Ctx = ();
///
///     fn transition(s: &Balance, delta: &i32, _: &()) -> Option<(Balance, Vec<()>)> {
///         Some((Balance(s.0 + *delta), vec![]))
///     }
/// }
///
/// let rules = RuleSet::<Wallet>::new()
///     .invariant("non_negative", |s| s.0 >= 0)
///     .post("bounded_step", |prev, _ev, next, _fx| {
///         if (next.0 - prev.0).abs() <= 100 { Ok(()) } else { Err("step too large") }
///     });
///
/// assert!(rules.check_trace(&Balance(10), &[5, -10], &()).is_ok());
/// assert!(rules.check_trace(&Balance(10), &[-20], &()).is_err());
/// ```
pub struct RuleSet<M: Machine> {
    pub(crate) assumptions: Vec<Assumption<M>>,
    pub(crate) invariants: Vec<Invariant<M>>,
    pub(crate) pre_conditions: Vec<PreCondition<M>>,
    pub(crate) post_conditions: Vec<PostCondition<M>>,
    pub(crate) reachability_targets: Vec<(Cow<'static, str>, ReachabilityTargetFn<M>)>,
    pub(crate) transition_counters: Vec<(Cow<'static, str>, TransitionCounterFn<M>)>,
    pub(crate) state_maxima: Vec<(Cow<'static, str>, StateMetricFn<M>)>,
    pub(crate) lints: Vec<LintRule<M>>,
    pub(crate) phase_rule_triggers: Vec<(Cow<'static, str>, PhaseRuleTrigger<MachinePhase<M>>)>,
    pub(crate) phase_rule_scopes: Vec<PhaseRuleScope<MachinePhase<M>>>,
    pub(crate) check_vacuous_rules: bool,
    pub(crate) event_formatter: Option<EventFormatter<M>>,
}

impl<M: Machine> fmt::Debug for RuleSet<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleSet")
            .field("assumptions", &self.assumptions.len())
            .field("invariants", &self.invariants.len())
            .field("pre_conditions", &self.pre_conditions.len())
            .field("post_conditions", &self.post_conditions.len())
            .field("reachability_targets", &self.reachability_targets.len())
            .field("transition_counters", &self.transition_counters.len())
            .field("state_maxima", &self.state_maxima.len())
            .field("lints", &self.lints.len())
            .finish_non_exhaustive()
    }
}

impl<M: Machine> Default for RuleSet<M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M: Machine> RuleSet<M> {
    /// Create an empty rule set.
    #[must_use]
    pub fn new() -> Self {
        Self {
            assumptions: Vec::new(),
            invariants: Vec::new(),
            pre_conditions: Vec::new(),
            post_conditions: Vec::new(),
            reachability_targets: Vec::new(),
            transition_counters: Vec::new(),
            state_maxima: Vec::new(),
            lints: Vec::new(),
            phase_rule_triggers: Vec::new(),
            phase_rule_scopes: Vec::new(),
            check_vacuous_rules: false,
            event_formatter: None,
        }
    }

    /// Register a phase-scoped rule trigger for run-scoped vacuity tracking.
    pub(crate) fn register_phase_rule_trigger(
        &mut self,
        name: Cow<'static, str>,
        trigger: PhaseRuleTrigger<MachinePhase<M>>,
    ) {
        self.phase_rule_triggers.push((name, trigger));
    }

    /// Register a phase-scoped rule entry for [`VerifyReport::scope_summary`].
    pub(crate) fn register_phase_rule_scope(&mut self, scope: PhaseRuleScope<MachinePhase<M>>) {
        self.phase_rule_scopes.push(scope);
    }

    /// Mark the most recently pushed invariant as phase-scoped so it appears only
    /// under `phase_rules` (not duplicated under `invariants`) in `scope_summary()`.
    pub(crate) fn mark_last_invariant_phase_scoped(&mut self) {
        if let Some(last) = self.invariants.last_mut() {
            last.phase_scoped = true;
        }
    }

    /// Mark the most recently pushed post-condition as phase-scoped so it appears only
    /// under `phase_rules` (not duplicated under `transitions`) in `scope_summary()`.
    pub(crate) fn mark_last_post_phase_scoped(&mut self) {
        if let Some(last) = self.post_conditions.last_mut() {
            last.phase_scoped = true;
        }
    }

    /// Extract proof-scope metadata from this rule set and resolved verification bounds.
    pub(crate) fn extract_scope(
        &self,
        config: VerifyConfig,
        used_state_key: bool,
    ) -> ProofScope<MachinePhase<M>> {
        let (max_states, max_depth, max_steps) = match config.mode {
            Mode::Exhaustive { max_states: 0 } => (0, None, None),
            Mode::Exhaustive { max_states } => (max_states, config.max_depth, None),
            Mode::Auto => (DEFAULT_AUTO_MAX_STATES, config.max_depth, None),
            Mode::Fuzz { max_steps, .. } => (0, None, Some(max_steps)),
        };
        self.extract_scope_parts(max_states, max_depth, max_steps, used_state_key)
    }

    /// Extract proof-scope metadata from this rule set and explicit bounds.
    pub(crate) fn extract_scope_parts(
        &self,
        max_states: usize,
        max_depth: Option<usize>,
        max_steps: Option<usize>,
        used_state_key: bool,
    ) -> ProofScope<MachinePhase<M>> {
        let invariants = self
            .invariants
            .iter()
            .filter(|inv| !inv.phase_scoped)
            .map(|inv| inv.name.clone().into_owned())
            .collect();
        let reachability = self
            .reachability_targets
            .iter()
            .map(|(name, _)| name.clone().into_owned())
            .collect();
        let mut transitions: Vec<String> = self
            .pre_conditions
            .iter()
            .map(|pre| pre.name.clone().into_owned())
            .collect();
        transitions.extend(
            self.post_conditions
                .iter()
                .filter(|post| !post.phase_scoped)
                .map(|post| post.name.clone().into_owned()),
        );
        ProofScope {
            max_states,
            max_depth,
            max_steps,
            used_state_key: used_state_key && max_states > 0,
            events: super::report::EventScope::Dynamic,
            invariants,
            reachability,
            transitions,
            phase_rules: self.phase_rule_scopes.clone(),
        }
    }

    /// Enable vacuous phase-rule tracking for built-in `warn_vacuous_rules` lint.
    pub(crate) fn enable_vacuous_rules_check(&mut self) {
        self.check_vacuous_rules = true;
    }

    /// Enable dead-event tracking for built-in `warn_dead_events` lint.
    pub(crate) fn enable_dead_events_check(&mut self, formatter: EventFormatter<M>) {
        self.event_formatter = Some(formatter);
    }

    /// Returns `true` when at least one assumption is registered.
    #[inline]
    pub(crate) fn has_assumptions(&self) -> bool {
        !self.assumptions.is_empty()
    }

    /// Returns `true` when all registered assumptions hold for `(state, event)`.
    #[inline]
    pub(crate) fn check_assumptions(&self, state: &M::State, event: &M::Event) -> bool {
        self.assumptions.iter().all(|a| (a.check)(state, event))
    }

    /// Return the names of all registered assumptions in registration order.
    pub(crate) fn assumption_names(&self) -> Vec<String> {
        self.assumptions
            .iter()
            .map(|a| a.name.clone().into_owned())
            .collect()
    }

    /// Returns `true` when at least one reachability target is registered.
    #[inline]
    pub(crate) fn has_reachability_targets(&self) -> bool {
        !self.reachability_targets.is_empty()
    }

    /// Returns `true` when vacuous-rule tracking is active for this `RuleSet`.
    #[inline]
    pub(crate) fn tracks_vacuity(&self) -> bool {
        self.check_vacuous_rules && !self.phase_rule_triggers.is_empty()
    }

    /// Allocate a run-local phase-rule hit vector (empty when vacuity tracking is disabled).
    #[inline]
    pub(crate) fn init_phase_hits(&self) -> Vec<bool> {
        if self.tracks_vacuity() {
            vec![false; self.phase_rule_triggers.len()]
        } else {
            Vec::new()
        }
    }

    /// Record state-level phase-rule hits (`in_phase`, `forbid_transition`,
    /// `no_effects_in`, `forbid_effect_in`) into a run-local slice.
    #[inline]
    pub(crate) fn record_state_vacuity(&self, hits: &mut [bool], state: &M::State) {
        let phase = HasPhase::phase(state);
        for (hit, (_name, trigger)) in hits.iter_mut().zip(&self.phase_rule_triggers) {
            if !*hit && matches!(trigger, PhaseRuleTrigger::InPhase(p) if *p == phase) {
                *hit = true;
            }
        }
    }

    /// Record transition-level phase-rule hits (`on_enter`, `on_exit`, `on_transition`)
    /// into a run-local slice.
    #[inline]
    pub(crate) fn record_transition_vacuity(
        &self,
        hits: &mut [bool],
        prev: &M::State,
        next: &M::State,
    ) {
        let prev_phase = HasPhase::phase(prev);
        let next_phase = HasPhase::phase(next);
        for (hit, (_name, trigger)) in hits.iter_mut().zip(&self.phase_rule_triggers) {
            if *hit {
                continue;
            }
            let matched = match trigger {
                PhaseRuleTrigger::InPhase(_) => false,
                PhaseRuleTrigger::OnEnter(p) => prev_phase != *p && next_phase == *p,
                PhaseRuleTrigger::OnExit(p) => prev_phase == *p && next_phase != *p,
                PhaseRuleTrigger::OnTransition(from, to) => {
                    prev_phase == *from && next_phase == *to
                }
            };
            if matched {
                *hit = true;
            }
        }
    }

    /// Returns `true` when at least one transition counter is registered.
    #[inline]
    pub(crate) fn has_transition_counters(&self) -> bool {
        !self.transition_counters.is_empty()
    }

    /// Returns `true` when at least one state maximum tracker is registered.
    #[inline]
    pub(crate) fn has_state_maxima(&self) -> bool {
        !self.state_maxima.is_empty()
    }

    /// Record transition counters into a worker-local slice (fast-path skipped when empty).
    #[inline]
    pub(crate) fn record_transition_counters(
        &self,
        local: &mut [u64],
        prev: &M::State,
        event: &M::Event,
        next: &M::State,
        effects: &[M::Effect],
    ) {
        for (slot, (_name, pred)) in local.iter_mut().zip(&self.transition_counters) {
            if pred(prev, event, next, effects) {
                *slot += 1;
            }
        }
    }

    /// Record state maximum metrics into a worker-local slice (fast-path skipped when empty).
    #[inline]
    pub(crate) fn record_state_maxima(&self, local: &mut [u64], state: &M::State) {
        for (slot, (_name, metric)) in local.iter_mut().zip(&self.state_maxima) {
            let val = metric(state);
            if val > *slot {
                *slot = val;
            }
        }
    }

    /// Materialize accumulated transition counters into a sorted map.
    pub(crate) fn build_counters_map(&self, counts: &[u64]) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for ((name, _), &count) in self.transition_counters.iter().zip(counts) {
            out.entry(name.clone().into_owned())
                .and_modify(|existing| *existing += count)
                .or_insert(count);
        }
        out
    }

    /// Materialize accumulated state maxima into a sorted map.
    pub(crate) fn build_maxima_map(&self, maxima: &[u64]) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for ((name, _), &val) in self.state_maxima.iter().zip(maxima) {
            out.entry(name.clone().into_owned())
                .and_modify(|existing: &mut u64| *existing = (*existing).max(val))
                .or_insert(val);
        }
        out
    }

    /// Returns `true` when dead-event tracking is enabled on this `RuleSet`.
    #[inline]
    pub(crate) fn tracks_dead_events(&self) -> bool {
        self.event_formatter.is_some()
    }

    /// Record a transition's event activity into a thread-local map (no-op when disabled).
    #[inline]
    pub(crate) fn record_dead_event_local(
        &self,
        local: &mut FxHashMap<String, bool>,
        event: &M::Event,
        active: bool,
    ) {
        if let Some(ref format_event) = self.event_formatter {
            let key = format_event(event);
            local
                .entry(key)
                .and_modify(|was_active| *was_active |= active)
                .or_insert(active);
        }
    }

    /// Evaluate all registered lint hooks on `report` when no violation occurred.
    pub(crate) fn run_lints(&self, report: &mut VerifyReport<M>, diag: &RunDiagnostics) {
        if report.violation.is_some() {
            return;
        }
        let reachability_skipped = !self.reachability_targets.is_empty() && !report.exhaustive;
        if self.lints.is_empty()
            && !reachability_skipped
            && !self.check_vacuous_rules
            && self.event_formatter.is_none()
        {
            return;
        }
        let mut warnings = Vec::new();
        if reachability_skipped {
            for (name, _) in &self.reachability_targets {
                warnings.push(LintWarning {
                    rule: name.clone().into_owned(),
                    message: "skipped because exploration was not exhaustive".to_owned(),
                });
            }
        }
        for lint in &self.lints {
            if let Err(message) = (lint.check)(report) {
                warnings.push(LintWarning {
                    rule: lint.name.clone().into_owned(),
                    message,
                });
            }
        }
        if self.check_vacuous_rules {
            for (idx, (rule_name, _trigger)) in self.phase_rule_triggers.iter().enumerate() {
                if !diag.phase_rule_hits.get(idx).copied().unwrap_or(false) {
                    warnings.push(LintWarning {
                        rule: "vacuous_rule".to_owned(),
                        message: format!(
                            "phase-scoped rule `{rule_name}` was never triggered (0 hits)"
                        ),
                    });
                }
            }
        }
        if self.event_formatter.is_some() {
            let mut dead: Vec<String> = diag
                .dead_events
                .iter()
                .filter(|&(_key, &active)| !active)
                .map(|(key, _active)| key.clone())
                .collect();
            if !dead.is_empty() {
                dead.sort();
                warnings.push(LintWarning {
                    rule: "dead_events".to_owned(),
                    message: format!(
                        "{} dead event(s) never mutated state or emitted effects: {}",
                        dead.len(),
                        dead.join(", ")
                    ),
                });
            }
        }
        report.lints.extend(warnings);
    }

    /// Check all state invariants on `state`.
    pub fn check_invariants(&self, state: &M::State) -> Result<(), Box<Violation<M>>> {
        for inv in &self.invariants {
            if let Err(message) = (inv.check)(state) {
                return Err(Box::new(Violation {
                    kind: ViolationKind::Invariant,
                    rule: inv.name.clone().into_owned(),
                    message,
                    trace: Vec::new(),
                    state: Box::new(state.clone()),
                    seed_index: 0,
                    steps: Vec::new(),
                    shrunk_from: None,
                    fuzz_repro: None,
                    states_explored: 0,
                    transitions_explored: 0,
                    phases_reached: 0,
                    reached_phases: Vec::new(),
                    assumptions: self.assumption_names(),
                    scope: ProofScope::default(),
                }));
            }
        }
        Ok(())
    }

    /// Execute one transition via [`Machine::transition`] and verify pre-conditions,
    /// post-conditions, and invariants.
    ///
    /// Returns `Ok(None)` when [`Machine::transition`] rejects the event (no state
    /// change and no effects). Regular [`RuleSet::post`] conditions still run against
    /// `(state, event, state, &[])` without cloning `state`, whereas
    /// [`RuleSet::post_accepted`] conditions and next-state invariant re-evaluation
    /// are skipped.
    pub fn check_step(
        &self,
        state: &M::State,
        event: &M::Event,
        ctx: &M::Ctx,
    ) -> Result<Option<StepOutput<M>>, Box<Violation<M>>> {
        if !self.check_assumptions(state, event) {
            return Ok(None);
        }

        for pre in &self.pre_conditions {
            if let Err(message) = (pre.check)(state, event) {
                return Err(Box::new(Violation {
                    kind: ViolationKind::PreCondition,
                    rule: pre.name.clone().into_owned(),
                    message,
                    trace: vec![event.clone()],
                    state: Box::new(state.clone()),
                    seed_index: 0,
                    steps: Vec::new(),
                    shrunk_from: None,
                    fuzz_repro: None,
                    states_explored: 0,
                    transitions_explored: 0,
                    phases_reached: 0,
                    reached_phases: Vec::new(),
                    assumptions: self.assumption_names(),
                    scope: ProofScope::default(),
                }));
            }
        }

        let step_out = M::transition(state, event, ctx);
        let (accepted, next_ref, effects_slice) = match &step_out {
            Some((next, effects)) => (true, next, effects.as_slice()),
            None => (false, state, &[][..]),
        };

        for post in &self.post_conditions {
            if post.accepted_only && !accepted {
                continue;
            }
            if let Err(message) = (post.check)(state, event, next_ref, effects_slice) {
                return Err(Box::new(Violation {
                    kind: ViolationKind::PostCondition,
                    rule: post.name.clone().into_owned(),
                    message,
                    trace: vec![event.clone()],
                    state: Box::new(next_ref.clone()),
                    seed_index: 0,
                    steps: Vec::new(),
                    shrunk_from: None,
                    fuzz_repro: None,
                    states_explored: 0,
                    transitions_explored: 0,
                    phases_reached: 0,
                    reached_phases: Vec::new(),
                    assumptions: self.assumption_names(),
                    scope: ProofScope::default(),
                }));
            }
        }

        let Some((next, effects)) = step_out else {
            return Ok(None);
        };

        if let Err(mut violation) = self.check_invariants(&next) {
            violation.trace = vec![event.clone()];
            return Err(violation);
        }

        Ok(Some((next, effects)))
    }

    /// Replay `trace` from `init`, checking invariants and every step.
    ///
    /// On failure, returns the [`Violation`] with the exact prefix trace that triggered it and
    /// the checked trajectory in [`Violation::steps`].
    pub fn check_trace(
        &self,
        init: &M::State,
        trace: &[M::Event],
        ctx: &M::Ctx,
    ) -> Result<M::State, Box<Violation<M>>> {
        self.replay(init, trace, ctx, drop)
    }

    /// The one checked replay loop behind [`RuleSet::check_trace`] and `Proof::replay_from`:
    /// returns the final state, handing each accepted step's effects to `on_effects`.
    pub(crate) fn replay(
        &self,
        init: &M::State,
        trace: &[M::Event],
        ctx: &M::Ctx,
        mut on_effects: impl FnMut(Vec<M::Effect>),
    ) -> Result<M::State, Box<Violation<M>>> {
        self.check_invariants(init)?;
        let mut state = init.clone();
        for (idx, event) in trace.iter().enumerate() {
            match self.check_step(&state, event, ctx) {
                Ok(Some((next, effects))) => {
                    state = next;
                    on_effects(effects);
                }
                Ok(None) => {}
                Err(mut violation) => {
                    violation.trace = trace[..=idx].to_vec();
                    violation.steps = self.trajectory(init, &violation.trace, violation.kind, ctx);
                    return Err(violation);
                }
            }
        }
        Ok(state)
    }

    /// Rebuild the trajectory of a failed replay, one step per event of the violating prefix
    /// `trace`. Built only on failure so a passing replay keeps no per-event snapshots. Events
    /// filtered by an assumption (or rejected by the machine) leave the state unchanged, exactly
    /// as `check_step` saw them.
    fn trajectory(
        &self,
        init: &M::State,
        trace: &[M::Event],
        kind: ViolationKind,
        ctx: &M::Ctx,
    ) -> Vec<TraceStep<M>> {
        let mut state = init.clone();
        let mut steps = Vec::with_capacity(trace.len());
        for (idx, event) in trace.iter().enumerate() {
            // The failing (last) event passed every assumption, since rules only run after
            // them; it transitions unless a pre-condition blocked it.
            let applied = if idx + 1 == trace.len() {
                kind != ViolationKind::PreCondition
            } else {
                self.check_assumptions(&state, event)
            };
            let (next, effects) = applied
                .then(|| M::transition(&state, event, ctx))
                .flatten()
                .unwrap_or_else(|| (state.clone(), Vec::new()));
            let prev = core::mem::replace(&mut state, next.clone());
            steps.push(TraceStep::new(idx + 1, event.clone(), prev, next, effects));
        }
        steps
    }
}

#[cfg(test)]
mod tests {
    use super::RunDiagnostics;

    #[test]
    fn run_diagnostics_merge_resizes_and_ors_bits() {
        let mut a = RunDiagnostics {
            phase_rule_hits: vec![true],
            dead_events: [("ev_a".to_owned(), false), ("ev_b".to_owned(), true)]
                .into_iter()
                .collect(),
        };
        let b = RunDiagnostics {
            phase_rule_hits: vec![false, true, false],
            dead_events: [("ev_a".to_owned(), true), ("ev_b".to_owned(), false)]
                .into_iter()
                .collect(),
        };
        a.merge(b);
        assert_eq!(a.phase_rule_hits, vec![true, true, false]);
        assert_eq!(a.dead_events.get("ev_a"), Some(&true));
        assert_eq!(a.dead_events.get("ev_b"), Some(&true));

        // Merging a shorter vector into a longer one preserves tail entries.
        let c = RunDiagnostics {
            phase_rule_hits: vec![false],
            dead_events: Default::default(),
        };
        a.merge(c);
        assert_eq!(a.phase_rule_hits, vec![true, true, false]);

        // Merging equal-length vectors ORs without truncating.
        let d = RunDiagnostics {
            phase_rule_hits: vec![false, false, true],
            dead_events: Default::default(),
        };
        a.merge(d);
        assert_eq!(a.phase_rule_hits, vec![true, true, true]);
    }
}
