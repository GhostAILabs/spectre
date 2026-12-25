//! Layer 1 derived utility rules built strictly on top of Layer 0 [`RuleSet`] primitives.

use core::fmt;
use std::borrow::Cow;

use crate::verify::PhaseRuleScope;
use crate::verify::rules::{PhaseRuleTrigger, RuleOutcome, RuleSet, ensure};
use crate::{HasPhase, Machine, MachinePhase};

impl<M: Machine> RuleSet<M> {
    /// Add a state invariant that fails whenever `pred(state)` returns `true`.
    #[must_use]
    pub fn never<F>(self, name: impl Into<Cow<'static, str>>, pred: F) -> Self
    where
        F: Fn(&M::State) -> bool + Send + Sync + 'static,
    {
        self.invariant(name, move |state| !pred(state))
    }

    /// Add a phase-scoped state invariant that runs `f(state)` whenever
    /// `HasPhase::phase(state) == phase`.
    #[must_use]
    pub fn in_phase<F, R>(
        mut self,
        phase: MachinePhase<M>,
        name: impl Into<Cow<'static, str>>,
        f: F,
    ) -> Self
    where
        MachinePhase<M>: PartialEq + Send + Sync + 'static,
        F: Fn(&M::State) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.register_phase_rule_trigger(name.clone(), PhaseRuleTrigger::InPhase(phase.clone()));
        self.register_phase_rule_scope(PhaseRuleScope::InPhase {
            phase: phase.clone(),
            name: name.clone().into_owned(),
        });
        let mut this = self.invariant(name, move |state| {
            if HasPhase::phase(state) == phase {
                f(state).into_rule_result(&err_name)
            } else {
                Ok(())
            }
        });
        this.mark_last_invariant_phase_scoped();
        this
    }

    /// Add a state invariant forbidding the machine from ever reaching `phase`
    /// (including the initial state).
    #[must_use]
    pub fn forbid_phase(self, phase: MachinePhase<M>) -> Self
    where
        MachinePhase<M>: fmt::Debug + Send + Sync + 'static,
    {
        let name = format!("forbid_phase({phase:?})");
        self.invariant(name, move |state| {
            if HasPhase::phase(state) == phase {
                Err(format!("reached forbidden phase {phase:?}"))
            } else {
                Ok(())
            }
        })
    }

    /// Add a phase-scoped post-condition that runs `f(prev, ev, next, fx)` whenever
    /// the machine enters `phase`
    /// (`HasPhase::phase(prev) != phase && HasPhase::phase(next) == phase`).
    ///
    /// Excludes same-phase self-transitions; use [`Self::on_transition`] with `from == to`
    /// to check self-transitions.
    #[must_use]
    pub fn on_enter<F, R>(
        mut self,
        phase: MachinePhase<M>,
        name: impl Into<Cow<'static, str>>,
        f: F,
    ) -> Self
    where
        MachinePhase<M>: PartialEq + Send + Sync + 'static,
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.register_phase_rule_trigger(name.clone(), PhaseRuleTrigger::OnEnter(phase.clone()));
        self.register_phase_rule_scope(PhaseRuleScope::OnEnter {
            phase: phase.clone(),
            name: name.clone().into_owned(),
        });
        let mut this = self.post(name, move |prev, ev, next, fx| {
            if HasPhase::phase(prev) != phase && HasPhase::phase(next) == phase {
                f(prev, ev, next, fx).into_rule_result(&err_name)
            } else {
                Ok(())
            }
        });
        this.mark_last_post_phase_scoped();
        this
    }

    /// Add a phase-scoped post-condition that runs `f(prev, ev, next, fx)` whenever
    /// the machine exits `phase`
    /// (`HasPhase::phase(prev) == phase && HasPhase::phase(next) != phase`).
    ///
    /// Excludes same-phase self-transitions; use [`Self::on_transition`] with `from == to`
    /// to check self-transitions.
    #[must_use]
    pub fn on_exit<F, R>(
        mut self,
        phase: MachinePhase<M>,
        name: impl Into<Cow<'static, str>>,
        f: F,
    ) -> Self
    where
        MachinePhase<M>: PartialEq + Send + Sync + 'static,
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.register_phase_rule_trigger(name.clone(), PhaseRuleTrigger::OnExit(phase.clone()));
        self.register_phase_rule_scope(PhaseRuleScope::OnExit {
            phase: phase.clone(),
            name: name.clone().into_owned(),
        });
        let mut this = self.post(name, move |prev, ev, next, fx| {
            if HasPhase::phase(prev) == phase && HasPhase::phase(next) != phase {
                f(prev, ev, next, fx).into_rule_result(&err_name)
            } else {
                Ok(())
            }
        });
        this.mark_last_post_phase_scoped();
        this
    }

    /// Add a phase-scoped post-condition that runs `f(prev, ev, next, fx)` whenever
    /// the machine transitions from `from` to `to`
    /// (`HasPhase::phase(prev) == from && HasPhase::phase(next) == to`).
    ///
    /// Includes same-phase self-transitions when `from == to`.
    #[must_use]
    pub fn on_transition<F, R>(
        mut self,
        from: MachinePhase<M>,
        to: MachinePhase<M>,
        name: impl Into<Cow<'static, str>>,
        f: F,
    ) -> Self
    where
        MachinePhase<M>: PartialEq + Send + Sync + 'static,
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.register_phase_rule_trigger(
            name.clone(),
            PhaseRuleTrigger::OnTransition(from.clone(), to.clone()),
        );
        self.register_phase_rule_scope(PhaseRuleScope::OnTransition {
            from: from.clone(),
            to: to.clone(),
            name: name.clone().into_owned(),
        });
        let mut this = self.post(name, move |prev, ev, next, fx| {
            if HasPhase::phase(prev) == from && HasPhase::phase(next) == to {
                f(prev, ev, next, fx).into_rule_result(&err_name)
            } else {
                Ok(())
            }
        });
        this.mark_last_post_phase_scoped();
        this
    }

    /// Add a post-condition enforcing that every phase transition `(old_phase, next_phase)`
    /// satisfies `allow`.
    #[must_use]
    pub fn allow_phase_transitions<F>(self, name: impl Into<Cow<'static, str>>, allow: F) -> Self
    where
        F: Fn(MachinePhase<M>, MachinePhase<M>) -> bool + Send + Sync + 'static,
    {
        self.post(name, move |old, _ev, next, _fx| {
            ensure(
                allow(HasPhase::phase(old), HasPhase::phase(next)),
                "disallowed phase transition",
            )
        })
    }

    /// Add a post-condition forbidding any transition from `from` to `to`
    /// (including self-loops when `from == to`).
    ///
    /// Registers a source-phase vacuity tracker so [`Self::warn_vacuous_rules`] warns
    /// if `from` is never reached during exploration.
    ///
    /// # Example
    ///
    /// ```
    /// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
    /// # use count::*;
    /// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
    /// use spectre::verify::{Proof, RuleSet, ViolationKind};
    ///
    /// let rules = RuleSet::<Count>::new().forbid_transition(false, true);
    /// let violation = Proof::new(N(0), |_| vec![1, 2], rules).verify(100).unwrap_err();
    ///
    /// assert_eq!(violation.kind, ViolationKind::PostCondition);
    /// assert_eq!(violation.rule, "forbid_transition(false -> true)");
    /// ```
    #[must_use]
    pub fn forbid_transition(mut self, from: MachinePhase<M>, to: MachinePhase<M>) -> Self
    where
        MachinePhase<M>: fmt::Debug + Send + Sync + 'static,
    {
        let name: Cow<'static, str> = format!("forbid_transition({from:?} -> {to:?})").into();
        self.register_phase_rule_trigger(name.clone(), PhaseRuleTrigger::InPhase(from.clone()));
        self.register_phase_rule_scope(PhaseRuleScope::ForbidTransition {
            from: from.clone(),
            to: to.clone(),
        });
        let mut this = self.post(name, move |prev, _ev, next, _fx| {
            if HasPhase::phase(prev) == from && HasPhase::phase(next) == to {
                Err(format!("forbidden transition {from:?} -> {to:?}"))
            } else {
                Ok(())
            }
        });
        this.mark_last_post_phase_scoped();
        this
    }

    /// Add a post-condition forbidding any effects from being emitted by transitions
    /// starting in `phase`.
    ///
    /// Registers a source-phase vacuity tracker so [`Self::warn_vacuous_rules`] warns
    /// if `phase` is never reached during exploration.
    #[must_use]
    pub fn no_effects_in(mut self, phase: MachinePhase<M>) -> Self
    where
        MachinePhase<M>: fmt::Debug + Send + Sync + 'static,
    {
        let name: Cow<'static, str> = format!("no_effects_in({phase:?})").into();
        self.register_phase_rule_trigger(name.clone(), PhaseRuleTrigger::InPhase(phase.clone()));
        self.register_phase_rule_scope(PhaseRuleScope::NoEffectsIn {
            phase: phase.clone(),
        });
        let mut this = self.post(name, move |prev, _ev, _next, effects| {
            if HasPhase::phase(prev) == phase && !effects.is_empty() {
                Err(format!("emitted effect(s) while in phase {phase:?}"))
            } else {
                Ok(())
            }
        });
        this.mark_last_post_phase_scoped();
        this
    }

    /// Add a post-condition forbidding any effect matching `pred` from being emitted
    /// by transitions starting in `phase`.
    ///
    /// Registers a source-phase vacuity tracker so [`Self::warn_vacuous_rules`] warns
    /// if `phase` is never reached during exploration.
    #[must_use]
    pub fn forbid_effect_in<F>(
        mut self,
        phase: MachinePhase<M>,
        name: impl Into<Cow<'static, str>>,
        pred: F,
    ) -> Self
    where
        MachinePhase<M>: Send + Sync + 'static,
        F: Fn(&M::Effect) -> bool + Send + Sync + 'static,
    {
        let name: Cow<'static, str> = name.into();
        self.register_phase_rule_trigger(name.clone(), PhaseRuleTrigger::InPhase(phase.clone()));
        self.register_phase_rule_scope(PhaseRuleScope::ForbidEffectIn {
            phase: phase.clone(),
            name: name.clone().into_owned(),
        });
        let mut this = self.post(name, move |prev, _ev, _next, effects| {
            !(HasPhase::phase(prev) == phase && effects.iter().any(&pred))
        });
        this.mark_last_post_phase_scoped();
        this
    }

    /// Add a post-condition requiring that whenever any emitted effect satisfies `is_effect`,
    /// `allowed_when(prev, event, next)` returns [`RuleOutcome`] `Ok` (`true` / `Ok(())`).
    #[must_use]
    pub fn effect_requires<FE, FA, R>(
        self,
        name: impl Into<Cow<'static, str>>,
        is_effect: FE,
        allowed_when: FA,
    ) -> Self
    where
        FE: Fn(&M::Effect) -> bool + Send + Sync + 'static,
        FA: Fn(&M::State, &M::Event, &M::State) -> R + Send + Sync + 'static,
        R: RuleOutcome,
    {
        let name: Cow<'static, str> = name.into();
        let err_name = name.clone();
        self.post(name, move |prev, event, next, effects| {
            if effects.iter().any(&is_effect) {
                allowed_when(prev, event, next).into_rule_result(&err_name)
            } else {
                Ok(())
            }
        })
    }

    /// Add a post-condition enforcing that terminal states cannot mutate or emit effects.
    #[must_use]
    pub fn terminal_immutable(self) -> Self {
        self.post("terminal_immutable", |old, _ev, next, fx| {
            ensure(
                !HasPhase::is_terminal(old) || (next == old && fx.is_empty()),
                "terminal state mutated or emitted effects",
            )
        })
    }

    /// Require that every reachable state can reach at least one terminal state
    /// (`HasPhase::is_terminal(s) == true`).
    ///
    /// Checked via reverse-BFS after exhaustive BFS completes with no safety violation.
    /// When exploration is not exhaustive (bounded cap hit or fuzz mode), emits an
    /// advisory [`crate::verify::LintWarning`] instead of a false failure.
    ///
    /// # Example
    ///
    /// ```
    /// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
    /// # use count::*;
    /// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
    /// use spectre::VerifyResultExt;
    /// use spectre::verify::{Proof, RuleSet, ViolationKind};
    ///
    /// let rules = || RuleSet::<Count>::new().can_always_reach_terminal();
    /// Proof::new(N(0), |_| vec![1, 2], rules()).verify(100).assert_ok();
    ///
    /// // With increments of 2 only, `N(2)` is stuck short of the terminal `N(3)`.
    /// let violation = Proof::new(N(0), |_| vec![2], rules()).verify(100).unwrap_err();
    /// assert_eq!(violation.kind, ViolationKind::Reachability);
    /// ```
    #[must_use]
    pub fn can_always_reach_terminal(self) -> Self {
        self.can_always_reach("can_always_reach_terminal", |s| s.is_terminal())
    }
}
