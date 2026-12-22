use spectre_core::Machine;

use crate::report::{Violation, ViolationKind};

/// Returns `Ok(())` when `cond` is true, or `Err(msg)` otherwise.
#[inline]
pub const fn ensure(cond: bool, msg: &'static str) -> Result<(), &'static str> {
    if cond { Ok(()) } else { Err(msg) }
}

/// Function type for a state invariant check.
pub type InvariantFn<M> = fn(&<M as Machine>::State) -> Result<(), &'static str>;

/// Function type for a transition pre-condition check.
pub type PreConditionFn<M> = fn(
    &<M as Machine>::State,
    &<M as Machine>::Event,
    &<M as Machine>::Ctx,
) -> Result<(), &'static str>;

/// Function type for a transition post-condition check.
pub type PostConditionFn<M> = fn(
    &<M as Machine>::State,
    &<M as Machine>::Event,
    &<M as Machine>::State,
    &[<M as Machine>::Effect],
) -> Result<(), &'static str>;

/// Output of a single machine transition: `(next_state, effects)`.
pub type StepOutput<M> = (<M as Machine>::State, Vec<<M as Machine>::Effect>);

/// State invariant that must hold for every reachable state.
pub struct Invariant<M: Machine> {
    pub name: &'static str,
    pub check: InvariantFn<M>,
}

/// Pre-condition checked before a transition is executed.
pub struct PreCondition<M: Machine> {
    pub name: &'static str,
    pub check: PreConditionFn<M>,
}

/// Post-condition checked after a transition produces `(next_state, effects)`.
pub struct PostCondition<M: Machine> {
    pub name: &'static str,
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
    pub fn invariant(mut self, name: &'static str, check: InvariantFn<M>) -> Self {
        self.invariants.push(Invariant { name, check });
        self
    }

    /// Add a transition pre-condition.
    #[must_use]
    pub fn pre(mut self, name: &'static str, check: PreConditionFn<M>) -> Self {
        self.pre_conditions.push(PreCondition { name, check });
        self
    }

    /// Add a transition pre-condition (alias for [`Self::pre`]).
    #[must_use]
    pub fn pre_condition(self, name: &'static str, check: PreConditionFn<M>) -> Self {
        self.pre(name, check)
    }

    /// Add a transition post-condition.
    #[must_use]
    pub fn post(mut self, name: &'static str, check: PostConditionFn<M>) -> Self {
        self.post_conditions.push(PostCondition { name, check });
        self
    }

    /// Add a transition post-condition (alias for [`Self::post`]).
    #[must_use]
    pub fn post_condition(self, name: &'static str, check: PostConditionFn<M>) -> Self {
        self.post(name, check)
    }

    /// Check all state invariants on `state`.
    pub fn check_invariants(&self, state: &M::State) -> Result<(), Violation<M>> {
        for inv in &self.invariants {
            if let Err(message) = (inv.check)(state) {
                return Err(Violation {
                    kind: ViolationKind::Invariant,
                    rule: inv.name,
                    message,
                    trace: Vec::new(),
                    state: Box::new(state.clone()),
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
            if let Err(message) = (pre.check)(state, event, ctx) {
                return Err(Violation {
                    kind: ViolationKind::PreCondition,
                    rule: pre.name,
                    message,
                    trace: vec![event.clone()],
                    state: Box::new(state.clone()),
                });
            }
        }

        let (next, effects) = M::transition(state, event, ctx);

        for post in &self.post_conditions {
            if let Err(message) = (post.check)(state, event, &next, &effects) {
                return Err(Violation {
                    kind: ViolationKind::PostCondition,
                    rule: post.name,
                    message,
                    trace: vec![event.clone()],
                    state: Box::new(next),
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
