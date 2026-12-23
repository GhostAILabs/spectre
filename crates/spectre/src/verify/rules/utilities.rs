//! Layer 1 derived utility rules built strictly on top of Layer 0 [`RuleSet`] primitives.

use core::fmt;
use std::borrow::Cow;

use crate::Machine;

use super::{PhaseRuleTrigger, RuleOutcome, RuleSet, ensure};

impl<M: Machine> RuleSet<M> {
    /// Add a state invariant that fails whenever `pred(state)` returns `true`.
    #[must_use]
    pub fn never<F>(self, name: impl Into<Cow<'static, str>>, pred: F) -> Self
    where
        F: Fn(&M::State) -> bool + Send + Sync + 'static,
    {
        self.invariant(name, move |state| !pred(state))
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
        self.register_phase_rule_trigger(name.clone(), PhaseRuleTrigger::InPhase(phase.clone()));
        self.invariant(name, move |state| {
            if M::phase(state) == phase {
                f(state).into_rule_result(&err_name)
            } else {
                Ok(())
            }
        })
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
        self.register_phase_rule_trigger(name.clone(), PhaseRuleTrigger::OnEnter(phase.clone()));
        self.post(name, move |prev, ev, next, fx| {
            if M::phase(prev) != phase && M::phase(next) == phase {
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
        self.register_phase_rule_trigger(name.clone(), PhaseRuleTrigger::OnExit(phase.clone()));
        self.post(name, move |prev, ev, next, fx| {
            if M::phase(prev) == phase && M::phase(next) != phase {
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
        self.register_phase_rule_trigger(
            name.clone(),
            PhaseRuleTrigger::OnTransition(from.clone(), to.clone()),
        );
        self.post(name, move |prev, ev, next, fx| {
            if M::phase(prev) == from && M::phase(next) == to {
                f(prev, ev, next, fx).into_rule_result(&err_name)
            } else {
                Ok(())
            }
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

    /// Require that every reachable state can reach at least one terminal state
    /// (`M::is_terminal(s) == true`).
    ///
    /// Checked via reverse-BFS after exhaustive BFS completes with no safety violation.
    /// When exploration is not exhaustive (bounded cap hit or fuzz mode), emits an
    /// advisory [`super::LintWarning`] instead of a false failure.
    #[must_use]
    pub fn can_always_reach_terminal(self) -> Self {
        self.can_always_reach("can_always_reach_terminal", |s| M::is_terminal(s))
    }
}
