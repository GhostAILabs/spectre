//! Verification rule primitives (Layer 0), derived utilities (Layer 1),
//! built-in graph diagnostic lints, and concurrency lock-order checks.
//!
//! # Architecture
//!
//! - **Layer 0 (this module)**: Minimal verification primitives on [`RuleSet`]:
//!   [`RuleSet::invariant`], [`RuleSet::pre`], [`RuleSet::post`],
//!   [`RuleSet::can_always_reach`], [`RuleSet::count_transitions`],
//!   [`RuleSet::track_max`], and [`RuleSet::lint`].
//! - **Layer 1 (`utilities`)**: Ergonomic derived helpers (`never`, `in_phase`,
//!   `forbid_phase`, `on_enter`, `on_exit`, `on_transition`,
//!   `allow_phase_transitions`, `forbid_transition`, `no_effects_in`,
//!   `forbid_effect_in`, `terminal_immutable`, `can_always_reach_terminal`),
//!   each implemented purely in terms of Layer 0 primitives.
//! - **Built-in lints (`lints`)**: Graph diagnostics (`require_phases`,
//!   `warn_dead_ends`, `warn_vacuous_rules`, `warn_high_branching`,
//!   `warn_dead_events`).
//! - **Concurrency ([`concurrency`])**: Directed resource acquisition lock-order
//!   verification re-exported from [`crate::concurrency`].

pub mod concurrency;
mod lints;
mod utilities;

use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::{HasPhase, Machine, MachinePhase};

use super::engine::fxhash::FxHashMap;
use super::report::{LintWarning, VerifyReport, Violation, ViolationKind};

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

/// Boxed closure type for a generalized liveness target predicate.
pub(crate) type LivenessTargetFn<M> = Box<dyn Fn(&<M as Machine>::State) -> bool + Send + Sync>;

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

/// Collection of invariants, pre-conditions, post-conditions, liveness properties,
/// stat trackers, and lint hooks for a [`Machine`].
///
/// Rule closures are `Send + Sync`, so the same `RuleSet` works with both
/// single-threaded [`super::verify`] and multi-threaded [`super::verify_parallel`].
pub struct RuleSet<M: Machine> {
    pub(crate) invariants: Vec<Invariant<M>>,
    pub(crate) pre_conditions: Vec<PreCondition<M>>,
    pub(crate) post_conditions: Vec<PostCondition<M>>,
    pub(crate) liveness_targets: Vec<(Cow<'static, str>, LivenessTargetFn<M>)>,
    pub(crate) transition_counters: Vec<(Cow<'static, str>, TransitionCounterFn<M>)>,
    pub(crate) state_maxima: Vec<(Cow<'static, str>, StateMetricFn<M>)>,
    pub(crate) lints: Vec<LintRule<M>>,
    pub(crate) phase_rule_triggers: Vec<(Cow<'static, str>, PhaseRuleTrigger<MachinePhase<M>>)>,
    pub(crate) check_vacuous_rules: bool,
    pub(crate) check_dead_ends: bool,
    pub(crate) event_formatter: Option<EventFormatter<M>>,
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
            invariants: Vec::new(),
            pre_conditions: Vec::new(),
            post_conditions: Vec::new(),
            liveness_targets: Vec::new(),
            transition_counters: Vec::new(),
            state_maxima: Vec::new(),
            lints: Vec::new(),
            phase_rule_triggers: Vec::new(),
            check_vacuous_rules: false,
            check_dead_ends: false,
            event_formatter: None,
        }
    }

    /// Add a state invariant (Layer 0 primitive).
    #[must_use]
    pub fn invariant<F, R>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.invariants.push(Invariant {
            name,
            check: Box::new(move |state| check(state).into_rule_result(&err_name)),
        });
        self
    }

    /// Add a transition pre-condition (Layer 0 primitive).
    #[must_use]
    pub fn pre<F, R>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.pre_conditions.push(PreCondition {
            name,
            check: Box::new(move |state, event| check(state, event).into_rule_result(&err_name)),
        });
        self
    }

    /// Add a transition post-condition (Layer 0 primitive).
    #[must_use]
    pub fn post<F, R>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.post_conditions.push(PostCondition {
            name,
            check: Box::new(move |prev, event, next, effects| {
                check(prev, event, next, effects).into_rule_result(&err_name)
            }),
        });
        self
    }

    /// Require that every reachable state can reach at least one state satisfying
    /// `target_pred` (Layer 0 liveness primitive).
    ///
    /// Checks that reaching a target state remains possible from every reachable state
    /// (`AG EF`), not that every execution inevitably reaches it. A state already
    /// satisfying the target passes.
    ///
    /// Checked via reverse-BFS after exhaustive BFS completes with no safety violation.
    /// All registered `can_always_reach` properties share a single reverse-edge graph
    /// (zero overhead when none are registered). When exploration is not exhaustive
    /// (bounded cap hit or fuzz mode), emits an advisory [`LintWarning`] instead of a
    /// false failure.
    #[must_use]
    pub fn can_always_reach<F>(mut self, name: impl Into<Cow<'static, str>>, target_pred: F) -> Self
    where
        F: Fn(&M::State) -> bool + Send + Sync + 'static,
    {
        self.liveness_targets
            .push((name.into(), Box::new(target_pred)));
        self
    }

    /// Count all evaluated transitions matching `pred` under `name` (Layer 0 stat tracker).
    ///
    /// Accumulated with pure commutative addition (`+`) across workers so results are
    /// 100% deterministic in both single-threaded and parallel BFS, and recorded in
    /// [`VerifyReport::counters`] before [`Self::lint`] hooks run. Incurs zero overhead
    /// when unused.
    ///
    /// # Panics
    ///
    /// Panics if a transition counter with the same `name` has already been registered.
    #[must_use]
    pub fn count_transitions<F>(mut self, name: impl Into<Cow<'static, str>>, pred: F) -> Self
    where
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> bool + Send + Sync + 'static,
    {
        let name: Cow<'static, str> = name.into();
        assert!(
            !self.transition_counters.iter().any(|(n, _)| *n == name),
            "RuleSet::count_transitions: duplicate counter name `{name}`"
        );
        self.transition_counters.push((name, Box::new(pred)));
        self
    }

    /// Track the maximum value of `metric(state)` across all explored states under `name`
    /// (Layer 0 stat tracker).
    ///
    /// Reduced with pure commutative `max` across workers so results are 100%
    /// deterministic in both single-threaded and parallel BFS, and recorded in
    /// [`VerifyReport::maxima`] before [`Self::lint`] hooks run. Incurs zero overhead
    /// when unused.
    ///
    /// # Panics
    ///
    /// Panics if a state maximum tracker with the same `name` has already been registered.
    #[must_use]
    pub fn track_max<F>(mut self, name: impl Into<Cow<'static, str>>, metric: F) -> Self
    where
        F: Fn(&M::State) -> u64 + Send + Sync + 'static,
    {
        let name: Cow<'static, str> = name.into();
        assert!(
            !self.state_maxima.iter().any(|(n, _)| *n == name),
            "RuleSet::track_max: duplicate metric name `{name}`"
        );
        self.state_maxima.push((name, Box::new(metric)));
        self
    }

    /// Add an advisory lint hook evaluated on a passing [`VerifyReport`] (Layer 0 primitive).
    #[must_use]
    pub fn lint(
        mut self,
        name: impl Into<String>,
        f: impl Fn(&VerifyReport<M>) -> Result<(), String> + Send + Sync + 'static,
    ) -> Self {
        self.lints.push(LintRule {
            name: Cow::Owned(name.into()),
            check: Box::new(f),
        });
        self
    }

    /// Register a phase-scoped rule trigger for run-scoped vacuity tracking.
    pub(super) fn register_phase_rule_trigger(
        &mut self,
        name: Cow<'static, str>,
        trigger: PhaseRuleTrigger<MachinePhase<M>>,
    ) {
        self.phase_rule_triggers.push((name, trigger));
    }

    /// Returns `true` when at least one liveness target is registered.
    #[inline]
    pub(crate) fn has_liveness_targets(&self) -> bool {
        !self.liveness_targets.is_empty()
    }

    /// Returns `true` when [`Self::warn_dead_ends`] is enabled on this `RuleSet`.
    #[inline]
    pub(crate) fn checks_dead_ends(&self) -> bool {
        self.check_dead_ends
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
            if !*hit
                && let PhaseRuleTrigger::InPhase(ref p) = *trigger
                && phase == *p
            {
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

    /// Evaluate all registered lint hooks on `report` when `report.is_ok()`.
    pub(crate) fn run_lints(&self, report: &mut VerifyReport<M>, diag: &RunDiagnostics) {
        if !report.is_ok() {
            return;
        }
        let liveness_skipped = !self.liveness_targets.is_empty() && !report.exhaustive;
        if self.lints.is_empty()
            && !liveness_skipped
            && !self.check_vacuous_rules
            && self.event_formatter.is_none()
        {
            return;
        }
        let mut warnings = Vec::new();
        if liveness_skipped {
            for (name, _) in &self.liveness_targets {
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
    pub fn check_invariants(&self, state: &M::State) -> Result<(), Violation<M>> {
        for inv in &self.invariants {
            if let Err(message) = (inv.check)(state) {
                return Err(Violation {
                    kind: ViolationKind::Invariant,
                    rule: inv.name.clone().into_owned(),
                    message,
                    trace: Vec::new(),
                    state: Box::new(state.clone()),
                    seed_index: 0,
                    steps: Vec::new(),
                    shrunk_from: None,
                    fuzz_repro: None,
                });
            }
        }
        Ok(())
    }

    /// Execute one transition and verify pre-conditions, post-conditions, and invariants.
    pub fn check_step(
        &self,
        state: &M::State,
        event: &M::Event,
        ctx: &M::Ctx,
    ) -> Result<StepOutput<M>, Violation<M>> {
        for pre in &self.pre_conditions {
            if let Err(message) = (pre.check)(state, event) {
                return Err(Violation {
                    kind: ViolationKind::PreCondition,
                    rule: pre.name.clone().into_owned(),
                    message,
                    trace: vec![event.clone()],
                    state: Box::new(state.clone()),
                    seed_index: 0,
                    steps: Vec::new(),
                    shrunk_from: None,
                    fuzz_repro: None,
                });
            }
        }

        let (next, effects) = M::transition(state, event, ctx);

        for post in &self.post_conditions {
            if let Err(message) = (post.check)(state, event, &next, &effects) {
                return Err(Violation {
                    kind: ViolationKind::PostCondition,
                    rule: post.name.clone().into_owned(),
                    message,
                    trace: vec![event.clone()],
                    state: Box::new(next),
                    seed_index: 0,
                    steps: Vec::new(),
                    shrunk_from: None,
                    fuzz_repro: None,
                });
            }
        }

        if let Err(mut violation) = self.check_invariants(&next) {
            violation.trace = vec![event.clone()];
            return Err(violation);
        }

        Ok((next, effects))
    }

    /// Replay `trace` from `init`, checking invariants and every step.
    ///
    /// On failure, returns the [`Violation`] with the exact prefix trace that triggered it.
    pub fn check_trace(
        &self,
        init: &M::State,
        trace: &[M::Event],
        ctx: &M::Ctx,
    ) -> Result<M::State, Violation<M>> {
        self.check_invariants(init)?;

        let mut state = init.clone();
        for (idx, event) in trace.iter().enumerate() {
            match self.check_step(&state, event, ctx) {
                Ok((next, _)) => state = next,
                Err(mut violation) => {
                    violation.trace = trace[..=idx].to_vec();
                    return Err(violation);
                }
            }
        }

        Ok(state)
    }
}
