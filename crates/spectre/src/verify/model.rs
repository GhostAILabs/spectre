use core::fmt;
use core::hash::Hash;

use crate::Machine;
use crate::graph::PhaseGraph;

use super::{
    RuleSet, VerifyConfig, VerifyReport, Violation, verify, verify_from_seeds,
    verify_from_seeds_with_key, verify_with_key,
};

/// Output of a checked transition step or trace replay.
pub struct StepOutcome<M: Machine> {
    /// Resulting machine state after applying the event(s).
    pub state: M::State,
    /// Effects emitted during the step or replay.
    pub effects: Vec<M::Effect>,
}

impl<M: Machine> Clone for StepOutcome<M> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            effects: self.effects.clone(),
        }
    }
}

impl<M: Machine> PartialEq for StepOutcome<M>
where
    M::Effect: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.state == other.state && self.effects == other.effects
    }
}

impl<M: Machine> Eq for StepOutcome<M> where M::Effect: Eq {}

impl<M: Machine> fmt::Debug for StepOutcome<M>
where
    M::State: fmt::Debug,
    M::Effect: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepOutcome")
            .field("state", &self.state)
            .field("effects", &self.effects)
            .finish()
    }
}

/// Stateful, rule-checked runner for stepping through a [`Machine`] one event at a time.
///
/// Every transition checks pre-conditions, post-conditions, and invariants against `rules`.
/// When a step fails, the runner's state and trace are left unchanged and the returned
/// [`Violation`] carries the full trace including the failing event.
pub struct Runner<'a, M: Machine> {
    state: M::State,
    ctx: &'a M::Ctx,
    rules: &'a RuleSet<M>,
    trace: Vec<M::Event>,
}

impl<'a, M: Machine> Runner<'a, M> {
    /// Construct a new checked runner from `init`, verifying initial invariants immediately.
    pub fn new(
        init: M::State,
        ctx: &'a M::Ctx,
        rules: &'a RuleSet<M>,
    ) -> Result<Self, Violation<M>> {
        rules.check_invariants(&init)?;
        Ok(Self {
            state: init,
            ctx,
            rules,
            trace: Vec::new(),
        })
    }

    /// Apply `event` through `rules.check_step`.
    ///
    /// On success, advances `self.state`, appends `event` to `self.trace`, and returns the
    /// resulting [`StepOutcome`]. On failure, leaves `self.state` and `self.trace` unchanged
    /// and returns the [`Violation`] with the full trace including `event`.
    pub fn step(&mut self, event: M::Event) -> Result<StepOutcome<M>, Violation<M>> {
        match self.rules.check_step(&self.state, &event, self.ctx) {
            Ok((next, effects)) => {
                self.state = next.clone();
                self.trace.push(event);
                Ok(StepOutcome {
                    state: next,
                    effects,
                })
            }
            Err(mut violation) => {
                let mut full_trace = Vec::with_capacity(self.trace.len() + 1);
                full_trace.extend_from_slice(&self.trace);
                full_trace.push(event);
                violation.trace = full_trace;
                Err(violation)
            }
        }
    }

    /// Current machine state.
    #[must_use]
    pub fn state(&self) -> &M::State {
        &self.state
    }

    /// Coarse phase of the current state.
    #[must_use]
    pub fn phase(&self) -> M::Phase {
        M::phase(&self.state)
    }

    /// Sequence of events successfully applied so far.
    #[must_use]
    pub fn trace(&self) -> &[M::Event] {
        &self.trace
    }
}

/// Reusable bundle pairing a [`Machine`]'s context, event generator, and [`RuleSet`].
///
/// Allows running verification, multi-seed verification, phase-graph extraction,
/// trace replay, and interactive [`Runner`] sessions from a single definition.
pub struct Model<M: Machine, F> {
    ctx: M::Ctx,
    events: F,
    rules: RuleSet<M>,
}

impl<M, F> Model<M, F>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    /// Create a reusable model from its context, event generator, and rule set.
    #[must_use]
    pub fn new(ctx: M::Ctx, events: F, rules: RuleSet<M>) -> Self {
        Self { ctx, events, rules }
    }

    /// Verify this model starting from a single initial state `init`.
    pub fn verify(
        &self,
        init: &M::State,
        config: VerifyConfig,
    ) -> Result<VerifyReport<M>, Violation<M>>
    where
        M::State: Hash,
    {
        verify(init, &self.ctx, &self.rules, &self.events, config)
    }

    /// Verify this model starting from one or more initial `seeds`.
    pub fn verify_from_seeds(
        &self,
        seeds: &[M::State],
        config: VerifyConfig,
    ) -> Result<VerifyReport<M>, Violation<M>>
    where
        M::State: Hash,
    {
        verify_from_seeds(seeds, &self.ctx, &self.rules, &self.events, config)
    }

    /// Extract a [`PhaseGraph`] starting from `init` using the default state cap.
    #[must_use]
    pub fn graph(&self, init: &M::State) -> PhaseGraph<M::Phase>
    where
        M::State: Hash,
        M::Phase: Ord + fmt::Debug,
        M::Event: fmt::Debug,
    {
        PhaseGraph::from_machine::<M, _>(init, &self.ctx, &self.events)
    }

    /// Extract a [`PhaseGraph`] starting from `init`, exploring at most `max_states` unique states.
    #[must_use]
    pub fn graph_bounded(&self, init: &M::State, max_states: usize) -> PhaseGraph<M::Phase>
    where
        M::State: Hash,
        M::Phase: Ord + fmt::Debug,
        M::Event: fmt::Debug,
    {
        PhaseGraph::from_machine_bounded::<M, _>(init, &self.ctx, &self.events, max_states)
    }

    /// Replay `trace` from `init`, checking initial invariants and every step's rules.
    ///
    /// Returns the final state together with all effects emitted along the trace, or
    /// the first [`Violation`] carrying the exact prefix trace that failed.
    pub fn replay(
        &self,
        init: &M::State,
        trace: &[M::Event],
    ) -> Result<StepOutcome<M>, Violation<M>> {
        let mut runner = self.runner(init.clone())?;
        let mut effects = Vec::new();
        for event in trace {
            let step = runner.step(event.clone())?;
            effects.extend(step.effects);
        }
        Ok(StepOutcome {
            state: runner.state,
            effects,
        })
    }

    /// Start a checked [`Runner`] from `init`, verifying initial invariants immediately.
    pub fn runner(&self, init: M::State) -> Result<Runner<'_, M>, Violation<M>> {
        Runner::new(init, &self.ctx, &self.rules)
    }

    /// Attach a state-abstraction projection function for BFS deduplication.
    ///
    /// During verification, visited states are deduplicated by `state_key(&state)`
    /// instead of hashing the full `M::State`, while transitions, rules, liveness
    /// checks, and counterexample shrinking still run on the full `M::State`.
    #[must_use]
    pub fn state_key<K, KF>(self, state_key: KF) -> KeyedModel<M, F, KF>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        KeyedModel {
            ctx: self.ctx,
            events: self.events,
            rules: self.rules,
            state_key,
        }
    }
}

/// Reusable [`Model`] paired with a state-abstraction projection function `state_key`.
///
/// Created via [`Model::state_key`]. Deduplicates visited BFS states using `state_key(&state)`
/// while running transitions, rules, liveness checks, and counterexample shrinking on the
/// full `M::State`.
pub struct KeyedModel<M: Machine, F, KF> {
    ctx: M::Ctx,
    events: F,
    rules: RuleSet<M>,
    state_key: KF,
}

impl<M, F, KF> KeyedModel<M, F, KF>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    /// Verify this keyed model starting from a single initial state `init`.
    pub fn verify<K>(
        &self,
        init: &M::State,
        config: VerifyConfig,
    ) -> Result<VerifyReport<M>, Violation<M>>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        verify_with_key(
            init,
            &self.ctx,
            &self.rules,
            &self.events,
            config,
            &self.state_key,
        )
    }

    /// Verify this keyed model starting from one or more initial `seeds`.
    pub fn verify_from_seeds<K>(
        &self,
        seeds: &[M::State],
        config: VerifyConfig,
    ) -> Result<VerifyReport<M>, Violation<M>>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        verify_from_seeds_with_key(
            seeds,
            &self.ctx,
            &self.rules,
            &self.events,
            config,
            &self.state_key,
        )
    }

    /// Run exhaustive BFS verification up to `max_states` abstract states.
    pub fn verify_exhaustive<K>(
        &self,
        init: &M::State,
        max_states: usize,
    ) -> Result<VerifyReport<M>, Violation<M>>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        self.verify(init, VerifyConfig::exhaustive(max_states))
    }

    /// Run deterministic coverage-guided fuzzing on this model.
    pub fn verify_fuzz<K>(
        &self,
        init: &M::State,
        iterations: usize,
        max_steps: usize,
        rng_seed: u64,
    ) -> Result<VerifyReport<M>, Violation<M>>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        self.verify(init, VerifyConfig::fuzz(iterations, max_steps, rng_seed))
    }

    /// Replay `trace` from `init`, checking initial invariants and every step's rules.
    pub fn replay(
        &self,
        init: &M::State,
        trace: &[M::Event],
    ) -> Result<StepOutcome<M>, Violation<M>> {
        let mut runner = self.runner(init.clone())?;
        let mut effects = Vec::new();
        for event in trace {
            let step = runner.step(event.clone())?;
            effects.extend(step.effects);
        }
        Ok(StepOutcome {
            state: runner.state,
            effects,
        })
    }

    /// Start a checked [`Runner`] from `init`, verifying initial invariants immediately.
    pub fn runner(&self, init: M::State) -> Result<Runner<'_, M>, Violation<M>> {
        Runner::new(init, &self.ctx, &self.rules)
    }
}
