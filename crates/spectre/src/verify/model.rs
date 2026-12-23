use core::fmt;
use core::hash::Hash;

use crate::graph::PhaseGraph;
use crate::{HasPhase, Machine, MachinePhase};

use super::{
    RuleSet, VerifyConfig, VerifyReport, VerifyResult, Violation, verify, verify_from_seeds,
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
    pub fn phase(&self) -> MachinePhase<M> {
        HasPhase::phase(&self.state)
    }

    /// Sequence of events successfully applied so far.
    #[must_use]
    pub fn trace(&self) -> &[M::Event] {
        &self.trace
    }
}

fn assert_check_report<M: Machine>(result: VerifyResult<M>, max_states: usize) -> VerifyReport<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
    M::Effect: fmt::Debug,
    MachinePhase<M>: fmt::Debug,
{
    let report = VerifyReport::from_result(result);
    assert!(
        report.is_ok(),
        "Model::check failed with violation:\n{}",
        report.format_pretty()
    );
    assert!(
        report.exhaustive,
        "Model::check did not exhaust state space within max_states={max_states}:\n{}",
        report.format_pretty()
    );
    assert!(
        report.lints.is_empty(),
        "Model::check failed with {} lint warning(s):\n{}",
        report.lints.len(),
        report.format_pretty()
    );
    report
}

/// Reusable bundle pairing a [`Machine`]'s initial state, context, event generator, and [`RuleSet`].
///
/// Allows running exhaustive checks ([`Model::check`]), raw verification, multi-seed verification,
/// phase-graph extraction, trace replay, and interactive [`Runner`] sessions from a single definition.
pub struct Model<M: Machine, F> {
    init: M::State,
    ctx: M::Ctx,
    events: F,
    rules: RuleSet<M>,
}

impl<M, F> Model<M, F>
where
    M: Machine<Ctx = ()>,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    /// Create a reusable model for a context-free (`Ctx = ()`) machine from its initial state,
    /// event generator, and rule set.
    #[must_use]
    pub fn new(init: M::State, events: F, rules: RuleSet<M>) -> Self {
        Self {
            init,
            ctx: (),
            events,
            rules,
        }
    }
}

impl<M, F> Model<M, F>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    /// Create a reusable model with an explicit context `ctx` from its initial state,
    /// context, event generator, and rule set.
    #[must_use]
    pub fn with_ctx(init: M::State, ctx: M::Ctx, events: F, rules: RuleSet<M>) -> Self {
        Self {
            init,
            ctx,
            events,
            rules,
        }
    }

    /// Run exhaustive BFS verification up to `max_states`, panicking with
    /// [`VerifyReport::format_pretty`] on any violation, non-exhaustive truncation,
    /// or lint warning.
    ///
    /// # Panics
    ///
    /// Panics if verification finds a counterexample, hits `max_states` before exhausting
    /// the state space, or produces any lint warning.
    pub fn check(&self, max_states: usize) -> VerifyReport<M>
    where
        M::State: Hash + fmt::Debug,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
        MachinePhase<M>: fmt::Debug,
    {
        assert_check_report(
            self.verify(VerifyConfig::exhaustive(max_states)),
            max_states,
        )
    }

    /// Verify this model starting from its configured initial state.
    pub fn verify(&self, config: VerifyConfig) -> VerifyResult<M>
    where
        M::State: Hash,
    {
        verify(&self.init, &self.ctx, &self.rules, &self.events, config)
    }

    /// Verify this model starting from an alternate initial state `init`.
    pub fn verify_from(&self, init: &M::State, config: VerifyConfig) -> VerifyResult<M>
    where
        M::State: Hash,
    {
        verify(init, &self.ctx, &self.rules, &self.events, config)
    }

    /// Verify this model starting from one or more initial `seeds`.
    pub fn verify_from_seeds(&self, seeds: &[M::State], config: VerifyConfig) -> VerifyResult<M>
    where
        M::State: Hash,
    {
        verify_from_seeds(seeds, &self.ctx, &self.rules, &self.events, config)
    }

    /// Extract a [`PhaseGraph`] starting from this model's initial state using the default state cap.
    #[must_use]
    pub fn graph(&self) -> PhaseGraph<MachinePhase<M>>
    where
        M::State: Hash,
        MachinePhase<M>: Ord + fmt::Debug,
        M::Event: fmt::Debug,
    {
        PhaseGraph::from_machine::<M, _>(&self.init, &self.ctx, &self.events)
    }

    /// Extract a [`PhaseGraph`] starting from this model's initial state, exploring at most
    /// `max_states` unique states.
    #[must_use]
    pub fn graph_bounded(&self, max_states: usize) -> PhaseGraph<MachinePhase<M>>
    where
        M::State: Hash,
        MachinePhase<M>: Ord + fmt::Debug,
        M::Event: fmt::Debug,
    {
        PhaseGraph::from_machine_bounded::<M, _>(&self.init, &self.ctx, &self.events, max_states)
    }

    /// Replay `trace` from this model's initial state, checking initial invariants and every
    /// step's rules.
    ///
    /// Returns the final state together with all effects emitted along the trace, or
    /// the first [`Violation`] carrying the exact prefix trace that failed.
    pub fn replay(&self, trace: &[M::Event]) -> Result<StepOutcome<M>, Violation<M>> {
        self.replay_from(&self.init, trace)
    }

    /// Replay `trace` from an alternate initial state `init`, checking initial invariants and
    /// every step's rules.
    pub fn replay_from(
        &self,
        init: &M::State,
        trace: &[M::Event],
    ) -> Result<StepOutcome<M>, Violation<M>> {
        let mut runner = self.runner_from(init.clone())?;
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

    /// Start a checked [`Runner`] from this model's initial state, verifying initial invariants
    /// immediately.
    pub fn runner(&self) -> Result<Runner<'_, M>, Violation<M>> {
        Runner::new(self.init.clone(), &self.ctx, &self.rules)
    }

    /// Start a checked [`Runner`] from an alternate initial state `init`, verifying initial
    /// invariants immediately.
    pub fn runner_from(&self, init: M::State) -> Result<Runner<'_, M>, Violation<M>> {
        Runner::new(init, &self.ctx, &self.rules)
    }

    /// Attach a state-abstraction projection function for BFS deduplication.
    ///
    /// During verification and phase-graph extraction, visited states are deduplicated by
    /// `state_key(&state)` instead of hashing the full `M::State`, while transitions, rules,
    /// liveness checks, and counterexample shrinking still run on the full `M::State`.
    #[must_use]
    pub fn state_key<K, KF>(self, state_key: KF) -> KeyedModel<M, F, KF>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        KeyedModel {
            init: self.init,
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
    init: M::State,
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
    /// Run exhaustive BFS verification up to `max_states` abstract states, panicking with
    /// [`VerifyReport::format_pretty`] on any violation, non-exhaustive truncation,
    /// or lint warning.
    ///
    /// # Panics
    ///
    /// Panics if verification finds a counterexample, hits `max_states` before exhausting
    /// the abstract state space, or produces any lint warning.
    pub fn check<K>(&self, max_states: usize) -> VerifyReport<M>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
        M::State: fmt::Debug,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
        MachinePhase<M>: fmt::Debug,
    {
        assert_check_report(
            self.verify(VerifyConfig::exhaustive(max_states)),
            max_states,
        )
    }

    /// Verify this keyed model starting from its configured initial state.
    pub fn verify<K>(&self, config: VerifyConfig) -> VerifyResult<M>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        verify_with_key(
            &self.init,
            &self.ctx,
            &self.rules,
            &self.events,
            config,
            &self.state_key,
        )
    }

    /// Verify this keyed model starting from an alternate initial state `init`.
    pub fn verify_from<K>(&self, init: &M::State, config: VerifyConfig) -> VerifyResult<M>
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
    pub fn verify_from_seeds<K>(&self, seeds: &[M::State], config: VerifyConfig) -> VerifyResult<M>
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
    pub fn verify_exhaustive<K>(&self, max_states: usize) -> VerifyResult<M>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        self.verify(VerifyConfig::exhaustive(max_states))
    }

    /// Run deterministic random-walk fuzzing on this model.
    pub fn verify_fuzz<K>(
        &self,
        iterations: usize,
        max_steps: usize,
        rng_seed: u64,
    ) -> VerifyResult<M>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        self.verify(VerifyConfig::fuzz(iterations, max_steps, rng_seed))
    }

    /// Extract a [`PhaseGraph`] starting from this model's initial state using the default
    /// state cap, deduplicating visited states by `state_key`.
    #[must_use]
    pub fn graph<K>(&self) -> PhaseGraph<MachinePhase<M>>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
        MachinePhase<M>: Ord + fmt::Debug,
        M::Event: fmt::Debug,
    {
        PhaseGraph::from_machine_with_key::<M, _, K, _>(
            &self.init,
            &self.ctx,
            &self.events,
            &self.state_key,
        )
    }

    /// Extract a [`PhaseGraph`] starting from this model's initial state, exploring at most
    /// `max_states` abstract states deduplicated by `state_key`.
    #[must_use]
    pub fn graph_bounded<K>(&self, max_states: usize) -> PhaseGraph<MachinePhase<M>>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
        MachinePhase<M>: Ord + fmt::Debug,
        M::Event: fmt::Debug,
    {
        PhaseGraph::from_machine_bounded_with_key::<M, _, K, _>(
            &self.init,
            &self.ctx,
            &self.events,
            max_states,
            &self.state_key,
        )
    }

    /// Replay `trace` from this model's initial state, checking initial invariants and every
    /// step's rules.
    pub fn replay(&self, trace: &[M::Event]) -> Result<StepOutcome<M>, Violation<M>> {
        self.replay_from(&self.init, trace)
    }

    /// Replay `trace` from an alternate initial state `init`, checking initial invariants and
    /// every step's rules.
    pub fn replay_from(
        &self,
        init: &M::State,
        trace: &[M::Event],
    ) -> Result<StepOutcome<M>, Violation<M>> {
        let mut runner = self.runner_from(init.clone())?;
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

    /// Start a checked [`Runner`] from this model's initial state, verifying initial invariants
    /// immediately.
    pub fn runner(&self) -> Result<Runner<'_, M>, Violation<M>> {
        Runner::new(self.init.clone(), &self.ctx, &self.rules)
    }

    /// Start a checked [`Runner`] from an alternate initial state `init`, verifying initial
    /// invariants immediately.
    pub fn runner_from(&self, init: M::State) -> Result<Runner<'_, M>, Violation<M>> {
        Runner::new(init, &self.ctx, &self.rules)
    }
}
