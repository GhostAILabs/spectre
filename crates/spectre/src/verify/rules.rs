use std::borrow::Cow;

use crate::Machine;

use super::report::{Violation, ViolationKind};

/// Returns `Ok(())` when `cond` is true, or `Err(msg)` otherwise.
#[inline]
pub fn ensure<E>(cond: bool, msg: E) -> Result<(), E> {
    if cond { Ok(()) } else { Err(msg) }
}

/// Boxed closure type for a state invariant check.
pub type InvariantFn<M> = Box<dyn Fn(&<M as Machine>::State) -> Result<(), String>>;

/// Boxed closure type for a transition pre-condition check.
pub type PreConditionFn<M> =
    Box<dyn Fn(&<M as Machine>::State, &<M as Machine>::Event) -> Result<(), String>>;

/// Boxed closure type for a transition post-condition check.
pub type PostConditionFn<M> = Box<
    dyn Fn(
        &<M as Machine>::State,
        &<M as Machine>::Event,
        &<M as Machine>::State,
        &[<M as Machine>::Effect],
    ) -> Result<(), String>,
>;

/// Output of a single machine transition: `(next_state, effects)`.
pub type StepOutput<M> = (<M as Machine>::State, Vec<<M as Machine>::Effect>);

/// State invariant that must hold for every reachable state.
pub struct Invariant<M: Machine> {
    pub name: Cow<'static, str>,
    pub check: InvariantFn<M>,
}

/// Pre-condition checked before a transition is executed.
pub struct PreCondition<M: Machine> {
    pub name: Cow<'static, str>,
    pub check: PreConditionFn<M>,
}

/// Post-condition checked after a transition produces `(next_state, effects)`.
pub struct PostCondition<M: Machine> {
    pub name: Cow<'static, str>,
    pub check: PostConditionFn<M>,
}

/// Collection of invariants, pre-conditions, and post-conditions for a [`Machine`].
pub struct RuleSet<M: Machine> {
    pub invariants: Vec<Invariant<M>>,
    pub pre_conditions: Vec<PreCondition<M>>,
    pub post_conditions: Vec<PostCondition<M>>,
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
        }
    }

    /// Add a state invariant.
    #[must_use]
    pub fn invariant<F, E>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State) -> Result<(), E> + 'static,
        E: Into<String>,
    {
        self.invariants.push(Invariant {
            name: name.into(),
            check: Box::new(move |state| check(state).map_err(Into::into)),
        });
        self
    }

    /// Add a transition pre-condition.
    #[must_use]
    pub fn pre<F, E>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event) -> Result<(), E> + 'static,
        E: Into<String>,
    {
        self.pre_conditions.push(PreCondition {
            name: name.into(),
            check: Box::new(move |state, event| check(state, event).map_err(Into::into)),
        });
        self
    }

    /// Add a transition pre-condition (alias for [`Self::pre`]).
    #[must_use]
    pub fn pre_condition<F, E>(self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event) -> Result<(), E> + 'static,
        E: Into<String>,
    {
        self.pre(name, check)
    }

    /// Add a transition post-condition.
    #[must_use]
    pub fn post<F, E>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> Result<(), E> + 'static,
        E: Into<String>,
    {
        self.post_conditions.push(PostCondition {
            name: name.into(),
            check: Box::new(move |prev, event, next, effects| {
                check(prev, event, next, effects).map_err(Into::into)
            }),
        });
        self
    }

    /// Add a transition post-condition (alias for [`Self::post`]).
    #[must_use]
    pub fn post_condition<F, E>(self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> Result<(), E> + 'static,
        E: Into<String>,
    {
        self.post(name, check)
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

    /// Add a state invariant forbidding the machine from reaching `phase`.
    #[must_use]
    pub fn forbid_phase(self, name: impl Into<Cow<'static, str>>, phase: M::Phase) -> Self
    where
        M::Phase: 'static,
    {
        self.invariant(name, move |state| {
            ensure(M::phase(state) != phase, "reached forbidden phase")
        })
    }

    /// Add a post-condition enforcing that every phase transition `(old_phase, next_phase)`
    /// satisfies `allow`.
    #[must_use]
    pub fn allow_phase_transitions<F>(self, name: impl Into<Cow<'static, str>>, allow: F) -> Self
    where
        F: Fn(M::Phase, M::Phase) -> bool + 'static,
    {
        self.post(name, move |old, _ev, next, _fx| {
            ensure(
                allow(M::phase(old), M::phase(next)),
                "disallowed phase transition",
            )
        })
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
