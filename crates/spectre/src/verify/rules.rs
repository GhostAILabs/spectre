use core::fmt;
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::Machine;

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

/// Optional dead-event tracker attached only when [`RuleSet::warn_dead_events`] is enabled.
pub(crate) struct DeadEventTracker<M: Machine> {
    format_event: EventFormatter<M>,
    seen: Mutex<FxHashMap<String, bool>>,
}

/// Collection of invariants, pre-conditions, post-conditions, and lint hooks for a [`Machine`].
///
/// Rule closures are `Send + Sync`, so the same `RuleSet` works with both
/// single-threaded [`super::verify`] and multi-threaded [`super::verify_parallel`].
pub struct RuleSet<M: Machine> {
    pub(crate) invariants: Vec<Invariant<M>>,
    pub(crate) pre_conditions: Vec<PreCondition<M>>,
    pub(crate) post_conditions: Vec<PostCondition<M>>,
    pub(crate) lints: Vec<LintRule<M>>,
    pub(crate) check_can_always_reach_terminal: bool,
    pub(crate) phase_rule_hits: Vec<(Cow<'static, str>, Arc<AtomicBool>)>,
    pub(crate) check_vacuous_rules: bool,
    pub(crate) dead_event_tracker: Option<DeadEventTracker<M>>,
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
            lints: Vec::new(),
            check_can_always_reach_terminal: false,
            phase_rule_hits: Vec::new(),
            check_vacuous_rules: false,
            dead_event_tracker: None,
        }
    }

    /// Add a state invariant.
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

    /// Add a transition pre-condition.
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

    /// Add a transition post-condition.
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

    /// Add a post-condition enforcing that terminal states cannot mutate or emit effects.
    #[must_use]
    pub fn terminal_immutable(self) -> Self {
        self.post("terminal_immutable", |old, _ev, next, fx| {
            ensure(
                !M::is_terminal(old) || (next == old && fx.is_empty()),
                "terminal state mutated or emitted effects",
            )
        })
    }

    /// Add a post-condition enforcing that every phase transition `(old_phase, next_phase)`
    /// satisfies `allow`.
    #[must_use]
    pub fn allow_phase_transitions<F>(self, name: impl Into<Cow<'static, str>>, allow: F) -> Self
    where
        F: Fn(M::Phase, M::Phase) -> bool + Send + Sync + 'static,
    {
        self.post(name, move |old, _ev, next, _fx| {
            ensure(
                allow(M::phase(old), M::phase(next)),
                "disallowed phase transition",
            )
        })
    }

    /// Add a phase-scoped state invariant that runs `f(state)` whenever `M::phase(state) == phase`.
    #[must_use]
    pub fn in_phase<F, R>(
        mut self,
        phase: M::Phase,
        name: impl Into<Cow<'static, str>>,
        f: F,
    ) -> Self
    where
        M::Phase: PartialEq + Send + Sync + 'static,
        F: Fn(&M::State) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        let hit = Arc::new(AtomicBool::new(false));
        self.phase_rule_hits.push((name.clone(), Arc::clone(&hit)));
        self.invariant(name, move |state| {
            if M::phase(state) == phase {
                if !hit.load(Ordering::Relaxed) {
                    hit.store(true, Ordering::Relaxed);
                }
                f(state).into_rule_result(&err_name)
            } else {
                Ok(())
            }
        })
    }

    /// Add a phase-scoped post-condition that runs `f(prev, ev, next, fx)` whenever
    /// the machine enters `phase` (`M::phase(prev) != phase && M::phase(next) == phase`).
    ///
    /// Excludes same-phase self-transitions; use [`Self::on_transition`] with `from == to`
    /// to check self-transitions.
    #[must_use]
    pub fn on_enter<F, R>(
        mut self,
        phase: M::Phase,
        name: impl Into<Cow<'static, str>>,
        f: F,
    ) -> Self
    where
        M::Phase: PartialEq + Send + Sync + 'static,
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        let hit = Arc::new(AtomicBool::new(false));
        self.phase_rule_hits.push((name.clone(), Arc::clone(&hit)));
        self.post(name, move |prev, ev, next, fx| {
            if M::phase(prev) != phase && M::phase(next) == phase {
                if !hit.load(Ordering::Relaxed) {
                    hit.store(true, Ordering::Relaxed);
                }
                f(prev, ev, next, fx).into_rule_result(&err_name)
            } else {
                Ok(())
            }
        })
    }

    /// Add a phase-scoped post-condition that runs `f(prev, ev, next, fx)` whenever
    /// the machine exits `phase` (`M::phase(prev) == phase && M::phase(next) != phase`).
    ///
    /// Excludes same-phase self-transitions; use [`Self::on_transition`] with `from == to`
    /// to check self-transitions.
    #[must_use]
    pub fn on_exit<F, R>(
        mut self,
        phase: M::Phase,
        name: impl Into<Cow<'static, str>>,
        f: F,
    ) -> Self
    where
        M::Phase: PartialEq + Send + Sync + 'static,
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        let hit = Arc::new(AtomicBool::new(false));
        self.phase_rule_hits.push((name.clone(), Arc::clone(&hit)));
        self.post(name, move |prev, ev, next, fx| {
            if M::phase(prev) == phase && M::phase(next) != phase {
                if !hit.load(Ordering::Relaxed) {
                    hit.store(true, Ordering::Relaxed);
                }
                f(prev, ev, next, fx).into_rule_result(&err_name)
            } else {
                Ok(())
            }
        })
    }

    /// Add a phase-scoped post-condition that runs `f(prev, ev, next, fx)` whenever
    /// the machine transitions from `from` to `to` (`M::phase(prev) == from && M::phase(next) == to`).
    ///
    /// Includes same-phase self-transitions when `from == to`.
    #[must_use]
    pub fn on_transition<F, R>(
        mut self,
        from: M::Phase,
        to: M::Phase,
        name: impl Into<Cow<'static, str>>,
        f: F,
    ) -> Self
    where
        M::Phase: PartialEq + Send + Sync + 'static,
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        let hit = Arc::new(AtomicBool::new(false));
        self.phase_rule_hits.push((name.clone(), Arc::clone(&hit)));
        self.post(name, move |prev, ev, next, fx| {
            if M::phase(prev) == from && M::phase(next) == to {
                if !hit.load(Ordering::Relaxed) {
                    hit.store(true, Ordering::Relaxed);
                }
                f(prev, ev, next, fx).into_rule_result(&err_name)
            } else {
                Ok(())
            }
        })
    }

    /// Require that every reachable state can reach at least one terminal state
    /// (`M::is_terminal(s) == true`).
    ///
    /// Checked via reverse-BFS after exhaustive BFS completes with no safety violation.
    /// When exploration is not exhaustive (bounded cap hit or fuzz mode), emits an
    /// advisory [`LintWarning`] instead of a false failure.
    #[must_use]
    pub fn can_always_reach_terminal(mut self) -> Self {
        self.check_can_always_reach_terminal = true;
        self
    }

    /// Add an advisory lint hook evaluated on a passing [`VerifyReport`].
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

    /// Add a lint hook warning if any phase in `expected` was not reached during verification.
    #[must_use]
    pub fn require_phases(self, expected: &[M::Phase]) -> Self
    where
        M::Phase: PartialEq + Clone + fmt::Debug + Send + Sync + 'static,
    {
        let expected = expected.to_vec();
        self.lint("require_phases", move |report| {
            let missing = report.missing_phases(&expected);
            if missing.is_empty() {
                Ok(())
            } else {
                Err(format!("phase(s) not reached: {missing:?}"))
            }
        })
    }

    /// Add a lint hook warning if BFS discovered non-terminal dead-end states with no
    /// progress transitions (zero events or only self-loops).
    #[must_use]
    pub fn warn_dead_ends(self) -> Self {
        self.lint("warn_dead_ends", |report| {
            if report.dead_end_states == 0 {
                Ok(())
            } else {
                Err(format!(
                    "{} non-terminal dead-end state(s) with no progress transitions",
                    report.dead_end_states
                ))
            }
        })
    }

    /// Add a lint hook warning if any phase-scoped rule ([`Self::in_phase`],
    /// [`Self::on_enter`], [`Self::on_exit`], or [`Self::on_transition`]) was never
    /// triggered during verification (0 hits).
    #[must_use]
    pub fn warn_vacuous_rules(mut self) -> Self {
        self.check_vacuous_rules = true;
        self
    }

    /// Add a lint hook warning if any explored state generated more than
    /// `max_events_per_state` candidate events.
    #[must_use]
    pub fn warn_high_branching(self, max_events_per_state: usize) -> Self {
        self.lint("high_branching", move |report| {
            if report.max_branching > max_events_per_state {
                Err(format!(
                    "observed max branching factor {} exceeds threshold {}",
                    report.max_branching, max_events_per_state
                ))
            } else {
                Ok(())
            }
        })
    }

    /// Add a lint hook warning if any generated event was a 100% no-op across the
    /// entire verification run (never mutated state and never emitted effects).
    ///
    /// Incurs zero overhead when disabled.
    #[must_use]
    pub fn warn_dead_events(mut self) -> Self
    where
        M::Event: fmt::Debug,
    {
        self.dead_event_tracker = Some(DeadEventTracker {
            format_event: Box::new(|ev| format!("{ev:?}")),
            seen: Mutex::new(FxHashMap::default()),
        });
        self
    }

    /// Reset per-run lint trackers before starting a verification run so reusing a
    /// `RuleSet` across multiple runs is clean and thread-safe.
    pub(crate) fn reset_run_trackers(&self) {
        for (_name, hit) in &self.phase_rule_hits {
            hit.store(false, Ordering::Relaxed);
        }
        if let Some(ref tracker) = self.dead_event_tracker {
            tracker
                .seen
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
    }

    /// Returns `true` when dead-event tracking is enabled on this `RuleSet`.
    #[inline]
    pub(crate) fn tracks_dead_events(&self) -> bool {
        self.dead_event_tracker.is_some()
    }

    /// Record a transition's event activity into a thread-local map (no-op when disabled).
    #[inline]
    pub(crate) fn record_dead_event_local(
        &self,
        local: &mut FxHashMap<String, bool>,
        event: &M::Event,
        active: bool,
    ) {
        if let Some(ref tracker) = self.dead_event_tracker {
            let key = (tracker.format_event)(event);
            local
                .entry(key)
                .and_modify(|was_active| *was_active |= active)
                .or_insert(active);
        }
    }

    /// Merge a thread-local dead-event activity map into the shared tracker.
    pub(crate) fn merge_dead_events(&self, local: FxHashMap<String, bool>) {
        if local.is_empty() {
            return;
        }
        if let Some(ref tracker) = self.dead_event_tracker {
            let mut seen = tracker.seen.lock().unwrap_or_else(|e| e.into_inner());
            for (key, active) in local {
                seen.entry(key)
                    .and_modify(|was_active| *was_active |= active)
                    .or_insert(active);
            }
        }
    }

    /// Evaluate all registered lint hooks on `report` when `report.is_ok()`.
    pub(crate) fn run_lints(&self, report: &mut VerifyReport<M>) {
        if !report.is_ok() {
            return;
        }
        let liveness_skipped = self.check_can_always_reach_terminal && !report.exhaustive;
        if self.lints.is_empty()
            && !liveness_skipped
            && !self.check_vacuous_rules
            && self.dead_event_tracker.is_none()
        {
            return;
        }
        let mut warnings = Vec::new();
        if liveness_skipped {
            warnings.push(LintWarning {
                rule: "can_always_reach_terminal".to_owned(),
                message: "skipped because exploration was not exhaustive".to_owned(),
            });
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
            for (rule_name, hit) in &self.phase_rule_hits {
                if !hit.load(Ordering::Relaxed) {
                    warnings.push(LintWarning {
                        rule: "vacuous_rule".to_owned(),
                        message: format!(
                            "phase-scoped rule `{rule_name}` was never triggered (0 hits)"
                        ),
                    });
                }
            }
        }
        if let Some(ref tracker) = self.dead_event_tracker {
            let seen = tracker.seen.lock().unwrap_or_else(|e| e.into_inner());
            let mut dead: Vec<String> = seen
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
        report.lints = warnings;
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

// Utility rules (built on top of primitives)
impl<M: Machine> RuleSet<M> {
    /// Add a state invariant that fails whenever `pred(state)` returns `true`.
    #[must_use]
    pub fn never<F>(self, name: impl Into<Cow<'static, str>>, pred: F) -> Self
    where
        F: Fn(&M::State) -> bool + Send + Sync + 'static,
    {
        self.invariant(name, move |state| !pred(state))
    }

    /// Add a state invariant forbidding the machine from ever reaching `phase`
    /// (including the initial state).
    #[must_use]
    pub fn forbid_phase(self, phase: M::Phase) -> Self
    where
        M::Phase: fmt::Debug + Send + Sync + 'static,
    {
        let name = format!("forbid_phase({phase:?})");
        self.invariant(name, move |state| {
            if M::phase(state) == phase {
                Err(format!("reached forbidden phase {phase:?}"))
            } else {
                Ok(())
            }
        })
    }

    /// Add a post-condition forbidding any transition from `from` to `to`
    /// (including self-loops when `from == to`).
    #[must_use]
    pub fn forbid_transition(self, from: M::Phase, to: M::Phase) -> Self
    where
        M::Phase: fmt::Debug + Send + Sync + 'static,
    {
        let name = format!("forbid_transition({from:?} -> {to:?})");
        self.post(name, move |prev, _ev, next, _fx| {
            if M::phase(prev) == from && M::phase(next) == to {
                Err(format!("forbidden transition {from:?} -> {to:?}"))
            } else {
                Ok(())
            }
        })
    }

    /// Add a post-condition forbidding any effects from being emitted by transitions
    /// starting in `phase`.
    #[must_use]
    pub fn no_effects_in(self, phase: M::Phase) -> Self
    where
        M::Phase: fmt::Debug + Send + Sync + 'static,
    {
        let name = format!("no_effects_in({phase:?})");
        self.post(name, move |prev, _ev, _next, effects| {
            if M::phase(prev) == phase && !effects.is_empty() {
                Err(format!("emitted effect(s) while in phase {phase:?}"))
            } else {
                Ok(())
            }
        })
    }

    /// Add a post-condition forbidding any effect matching `pred` from being emitted
    /// by transitions starting in `phase`.
    #[must_use]
    pub fn forbid_effect_in<F>(
        self,
        phase: M::Phase,
        name: impl Into<Cow<'static, str>>,
        pred: F,
    ) -> Self
    where
        M::Phase: Send + Sync + 'static,
        F: Fn(&M::Effect) -> bool + Send + Sync + 'static,
    {
        self.post(name, move |prev, _ev, _next, effects| {
            !(M::phase(prev) == phase && effects.iter().any(&pred))
        })
    }
}
