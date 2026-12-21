use core::fmt;
use core::hash::Hash;
use std::collections::{HashSet, VecDeque};

use crate::Machine;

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

/// Category of proof rule that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViolationKind {
    Invariant,
    PreCondition,
    PostCondition,
}

/// Counterexample returned when a proof rule fails.
pub struct Violation<M: Machine> {
    pub kind: ViolationKind,
    pub rule: &'static str,
    pub message: &'static str,
    pub trace: Vec<M::Event>,
    pub state: Box<M::State>,
}

impl<M: Machine> Clone for Violation<M> {
    fn clone(&self) -> Self {
        Self {
            kind: self.kind,
            rule: self.rule,
            message: self.message,
            trace: self.trace.clone(),
            state: self.state.clone(),
        }
    }
}

impl<M: Machine> fmt::Debug for Violation<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Violation")
            .field("kind", &self.kind)
            .field("rule", &self.rule)
            .field("message", &self.message)
            .field("trace", &self.trace)
            .field("state", &self.state)
            .finish()
    }
}

impl<M: Machine> fmt::Display for Violation<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} `{}` failed: {} (trace len: {}, state: {:?})",
            self.kind,
            self.rule,
            self.message,
            self.trace.len(),
            self.state
        )
    }
}

impl<M: Machine> std::error::Error for Violation<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
{
}

/// Summary returned by [`ProofSuite::verify_bfs`] when all rules hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofReport {
    pub states_explored: usize,
    pub transitions_checked: usize,
    pub exhaustive: bool,
}

/// Collection of invariants, pre-conditions, and post-conditions for a [`Machine`].
pub struct ProofSuite<M: Machine> {
    pub invariants: Vec<Invariant<M>>,
    pub pre_conditions: Vec<PreCondition<M>>,
    pub post_conditions: Vec<PostCondition<M>>,
}

impl<M: Machine> Default for ProofSuite<M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M: Machine> ProofSuite<M> {
    /// Create an empty proof suite.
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
    pub fn pre_condition(mut self, name: &'static str, check: PreConditionFn<M>) -> Self {
        self.pre_conditions.push(PreCondition { name, check });
        self
    }

    /// Add a transition post-condition.
    #[must_use]
    pub fn post_condition(mut self, name: &'static str, check: PostConditionFn<M>) -> Self {
        self.post_conditions.push(PostCondition { name, check });
        self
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

    /// Explore reachable states from `init` using bounded breadth-first search.
    ///
    /// Checks all invariants on `init` and runs [`Self::check_step`] on every
    /// generated `(state, event)` pair up to `max_states` unique states.
    pub fn verify_bfs<F>(
        &self,
        init: M::State,
        events: F,
        ctx: &M::Ctx,
        max_states: usize,
    ) -> Result<ProofReport, Violation<M>>
    where
        M::State: Hash,
        F: Fn(&M::State) -> Vec<M::Event>,
    {
        self.check_invariants(&init)?;

        if max_states == 0 {
            return Ok(ProofReport {
                states_explored: 0,
                transitions_checked: 0,
                exhaustive: false,
            });
        }

        let mut visited: HashSet<M::State> = HashSet::new();
        let mut queue: VecDeque<(M::State, Vec<M::Event>)> = VecDeque::new();
        visited.insert(init.clone());
        queue.push_back((init, Vec::new()));

        let mut states_explored = 0usize;
        let mut transitions_checked = 0usize;
        let mut exhaustive = true;

        while let Some((state, trace)) = queue.pop_front() {
            states_explored += 1;

            for event in events(&state) {
                let (next, _effects) = match self.check_step(&state, &event, ctx) {
                    Ok(res) => res,
                    Err(mut violation) => {
                        let mut full_trace = trace.clone();
                        full_trace.push(event);
                        violation.trace = full_trace;
                        return Err(violation);
                    }
                };
                transitions_checked += 1;

                if !visited.contains(&next) {
                    if visited.len() >= max_states {
                        exhaustive = false;
                    } else {
                        visited.insert(next.clone());
                        let mut next_trace = trace.clone();
                        next_trace.push(event);
                        queue.push_back((next, next_trace));
                    }
                }
            }
        }

        Ok(ProofReport {
            states_explored,
            transitions_checked,
            exhaustive,
        })
    }
}
