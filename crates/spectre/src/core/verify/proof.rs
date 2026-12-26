use core::fmt;
use core::hash::Hash;

use crate::graph::{DEFAULT_MAX_STATES, PhaseGraph};
use crate::{Machine, MachinePhase};

use super::report::{EventScope, format_debug_label};
use super::{RuleSet, VerifyConfig, VerifyResult, Violation, engine};

/// Output of a checked trace replay via [`Proof::replay`] or [`Proof::replay_from`].
#[non_exhaustive]
pub struct ReplayOutcome<M: Machine> {
    /// Resulting machine state after applying all events in the trace.
    pub state: M::State,
    /// Effects emitted across all steps in the replay.
    pub effects: Vec<M::Effect>,
}

impl<M: Machine> Clone for ReplayOutcome<M> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            effects: self.effects.clone(),
        }
    }
}

impl<M: Machine> PartialEq for ReplayOutcome<M>
where
    M::Effect: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.state == other.state && self.effects == other.effects
    }
}

impl<M: Machine> Eq for ReplayOutcome<M> where M::Effect: Eq {}

impl<M: Machine> fmt::Debug for ReplayOutcome<M>
where
    M::State: fmt::Debug,
    M::Effect: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplayOutcome")
            .field("state", &self.state)
            .field("effects", &self.effects)
            .finish()
    }
}

/// Reusable verification harness pairing a [`Machine`]'s initial state, context, event generator, and [`RuleSet`].
///
/// Allows running verification ([`Proof::verify`]), multi-seed verification,
/// phase-graph extraction, and trace replay from a single definition.
///
/// # Example
///
/// ```
/// use spectre::{HasPhase, Machine, VerifyResultExt};
/// use spectre::verify::{RuleSet, Proof};
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// enum Door { Locked, Open }
///
/// impl HasPhase for Door {
///     type Phase = Self;
///     fn phase(&self) -> Self { *self }
/// }
///
/// #[derive(Clone, Copy, Debug)]
/// enum Event { Unlock, Lock }
///
/// struct DoorMachine;
/// impl Machine for DoorMachine {
///     type State = Door;
///     type Event = Event;
///     type Effect = ();
///     type Ctx = ();
///
///     fn transition(s: &Door, e: &Event, _: &()) -> Option<(Door, Vec<()>)> {
///         match (s, e) {
///             (Door::Locked, Event::Unlock) => Some((Door::Open, vec![])),
///             (Door::Open, Event::Lock) => Some((Door::Locked, vec![])),
///             _ => None,
///         }
///     }
/// }
///
/// let rules = RuleSet::<DoorMachine>::new()
///     .can_always_reach("can_lock", |s| matches!(s, Door::Locked));
/// let proof = Proof::new(Door::Locked, |_| vec![Event::Unlock, Event::Lock], rules);
/// let report = proof.verify(100).assert_ok();
/// assert_eq!(report.states_explored, 2);
/// ```
///
/// `KF` is the optional state-abstraction key attached by [`Proof::state_key`]; the default `()`
/// deduplicates on the full `M::State`.
pub struct Proof<M: Machine, F, KF = ()> {
    init: M::State,
    ctx: M::Ctx,
    events: F,
    finite_events: Option<Vec<String>>,
    rules: RuleSet<M>,
    state_key: KF,
}

fn attach_finite_events<M: Machine>(
    mut result: VerifyResult<M>,
    finite_events: &Option<Vec<String>>,
) -> VerifyResult<M> {
    if let Some(labels) = finite_events {
        match &mut result {
            Ok(report) => report.scope.events = EventScope::Finite(labels.clone()),
            Err(violation) => violation.scope.events = EventScope::Finite(labels.clone()),
        }
    }
    result
}

impl<M: Machine, F, KF> fmt::Debug for Proof<M, F, KF>
where
    M::State: fmt::Debug,
    M::Ctx: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proof")
            .field("init", &self.init)
            .field("ctx", &self.ctx)
            .field("rules", &self.rules)
            .finish_non_exhaustive()
    }
}

impl<M, F> Proof<M, F>
where
    M: Machine<Ctx = ()>,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    /// Create a reusable verifier for a context-free (`Ctx = ()`) machine from its initial state,
    /// event generator, and rule set.
    #[must_use]
    pub fn new(init: M::State, events: F, rules: RuleSet<M>) -> Self {
        Self::with_ctx(init, (), events, rules)
    }
}

impl<M> Proof<M, fn(&M::State) -> Vec<M::Event>>
where
    M: Machine<Ctx = ()>,
{
    /// Create a reusable verifier for a context-free (`Ctx = ()`) machine from a finite,
    /// state-independent list of events.
    ///
    /// Unlike [`Proof::new`] (which accepts an arbitrary closure and reports `events: dynamic`
    /// in [`VerifyReport::scope_summary`](super::VerifyReport::scope_summary)), this records the
    /// exact event names in `scope_summary()`.
    #[must_use]
    pub fn with_finite_events(
        init: M::State,
        events: impl IntoIterator<Item = M::Event>,
        rules: RuleSet<M>,
    ) -> Proof<M, impl Fn(&M::State) -> Vec<M::Event>>
    where
        M::Event: Clone + fmt::Debug,
    {
        Proof::with_ctx_finite_events(init, (), events, rules)
    }
}

impl<M> Proof<M, fn(&M::State) -> Vec<M::Event>>
where
    M: Machine,
{
    /// Create a reusable verifier with an explicit context `ctx` from a finite,
    /// state-independent list of events.
    ///
    /// Records the exact event names in [`VerifyReport::scope_summary`](super::VerifyReport::scope_summary).
    #[must_use]
    pub fn with_ctx_finite_events(
        init: M::State,
        ctx: M::Ctx,
        events: impl IntoIterator<Item = M::Event>,
        rules: RuleSet<M>,
    ) -> Proof<M, impl Fn(&M::State) -> Vec<M::Event>>
    where
        M::Event: Clone + fmt::Debug,
    {
        let events: Vec<M::Event> = events.into_iter().collect();
        let labels: Vec<String> = events.iter().map(format_debug_label).collect();
        Proof {
            init,
            ctx,
            events: move |_: &M::State| events.clone(),
            finite_events: Some(labels),
            rules,
            state_key: (),
        }
    }
}

impl<M, F> Proof<M, F>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    /// Create a reusable verifier with an explicit context `ctx` from its initial state,
    /// context, event generator, and rule set.
    #[must_use]
    pub fn with_ctx(init: M::State, ctx: M::Ctx, events: F, rules: RuleSet<M>) -> Self {
        Self {
            init,
            ctx,
            events,
            finite_events: None,
            rules,
            state_key: (),
        }
    }

    /// Verify this machine starting from its configured initial state.
    ///
    /// Accepts a plain `usize` (exhaustive BFS up to `max_states`), a [`Mode`](super::Mode),
    /// or a full [`VerifyConfig`]. Chain `.assert_ok()` (via [`VerifyResultExt`](super::VerifyResultExt))
    /// in tests to panic on any violation, non-exhaustive truncation, or lint warning.
    pub fn verify(&self, config: impl Into<VerifyConfig>) -> VerifyResult<M>
    where
        M::State: Hash,
    {
        self.verify_from_seeds(core::slice::from_ref(&self.init), config)
    }

    /// [`Proof::verify`] using the parallel BFS engine: the same checks and the same report.
    pub fn verify_parallel(&self, config: impl Into<VerifyConfig>) -> VerifyResult<M>
    where
        M::State: Hash + Send + Sync,
        M::Event: Send + Sync,
        M::Ctx: Sync,
        MachinePhase<M>: Send + Sync,
        F: Sync,
    {
        let result = engine::verify_parallel(
            core::slice::from_ref(&self.init),
            &self.ctx,
            &self.rules,
            &self.events,
            config.into(),
        );
        attach_finite_events(result, &self.finite_events)
    }

    /// Verify this machine starting from one or more initial `seeds`.
    pub fn verify_from_seeds(
        &self,
        seeds: &[M::State],
        config: impl Into<VerifyConfig>,
    ) -> VerifyResult<M>
    where
        M::State: Hash,
    {
        let result = engine::verify(seeds, &self.ctx, &self.rules, &self.events, config.into());
        attach_finite_events(result, &self.finite_events)
    }

    /// Extract a [`PhaseGraph`] starting from this verifier's initial state using the default state cap.
    ///
    /// # Example
    ///
    /// ```
    /// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
    /// # use count::*;
    /// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
    /// use spectre::verify::{Proof, RuleSet};
    ///
    /// let graph = Proof::new(N(0), |_| vec![1, 2], RuleSet::<Count>::new()).graph();
    /// assert_eq!(graph.initial, false); // `Count`'s phase is "reached 3?"
    /// assert!(graph.terminals.contains(&true));
    /// assert!(graph.edges.contains_key(&(false, true)));
    /// ```
    #[must_use]
    pub fn graph(&self) -> PhaseGraph<MachinePhase<M>>
    where
        M::State: Hash,
        MachinePhase<M>: Ord + fmt::Debug,
        M::Event: fmt::Debug,
    {
        self.graph_bounded(DEFAULT_MAX_STATES)
    }

    /// Extract a [`PhaseGraph`] starting from this verifier's initial state, exploring at most
    /// `max_states` unique states.
    #[must_use]
    pub fn graph_bounded(&self, max_states: usize) -> PhaseGraph<MachinePhase<M>>
    where
        M::State: Hash,
        MachinePhase<M>: Ord + fmt::Debug,
        M::Event: fmt::Debug,
    {
        PhaseGraph::from_machine::<M, _>(&self.init, &self.ctx, self.assumed_events(), max_states)
    }

    /// Attach a state-abstraction projection function for BFS deduplication.
    ///
    /// During verification and phase-graph extraction, visited states are deduplicated by
    /// `state_key(&state)` instead of hashing the full `M::State`, while transitions, rules,
    /// reachability checks, and counterexample shrinking still run on the full `M::State`.
    ///
    /// # Example
    ///
    /// ```
    /// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
    /// # use count::*;
    /// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
    /// use spectre::VerifyResultExt;
    /// use spectre::verify::{Proof, RuleSet};
    ///
    /// // Deduplicate on "finished?" only: BFS keeps one representative state per key.
    /// let report = Proof::new(N(0), |_| vec![3], RuleSet::<Count>::new())
    ///     .state_key(|s| s.0 == 3)
    ///     .verify(100)
    ///     .assert_ok();
    /// assert!(report.used_state_key);
    /// assert_eq!(report.states_explored, 2);
    /// ```
    #[must_use]
    pub fn state_key<K, KF>(self, state_key: KF) -> Proof<M, F, KF>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        Proof {
            init: self.init,
            ctx: self.ctx,
            events: self.events,
            finite_events: self.finite_events,
            rules: self.rules,
            state_key,
        }
    }
}

/// Verification and phase-graph extraction deduplicated by the attached [`Proof::state_key`].
impl<M, F, K, KF> Proof<M, F, KF>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
    K: Eq + Hash,
    KF: Fn(&M::State) -> K,
{
    /// Verify this keyed proof starting from its configured initial state.
    ///
    /// Accepts a plain `usize` (exhaustive BFS up to `max_states`), a [`Mode`](super::Mode),
    /// or a full [`VerifyConfig`]. Chain `.assert_ok()` (via [`VerifyResultExt`](super::VerifyResultExt))
    /// in tests to panic on any violation, non-exhaustive truncation, or lint warning.
    pub fn verify(&self, config: impl Into<VerifyConfig>) -> VerifyResult<M>
    where
        M::Event: PartialEq,
        M::Effect: PartialEq,
    {
        self.verify_from_seeds(core::slice::from_ref(&self.init), config)
    }

    /// Verify this keyed proof starting from one or more initial `seeds`.
    pub fn verify_from_seeds(
        &self,
        seeds: &[M::State],
        config: impl Into<VerifyConfig>,
    ) -> VerifyResult<M>
    where
        M::Event: PartialEq,
        M::Effect: PartialEq,
    {
        let result = engine::verify_with_key(
            seeds,
            &self.ctx,
            &self.rules,
            &self.events,
            config.into(),
            &self.state_key,
        );
        attach_finite_events(result, &self.finite_events)
    }

    /// Extract a [`PhaseGraph`] starting from this proof's initial state using the default
    /// state cap, deduplicating visited states by `state_key`.
    #[must_use]
    pub fn graph(&self) -> PhaseGraph<MachinePhase<M>>
    where
        MachinePhase<M>: Ord + fmt::Debug,
        M::Event: fmt::Debug,
    {
        self.graph_bounded(DEFAULT_MAX_STATES)
    }

    /// Extract a [`PhaseGraph`] starting from this proof's initial state, exploring at most
    /// `max_states` abstract states deduplicated by `state_key`.
    #[must_use]
    pub fn graph_bounded(&self, max_states: usize) -> PhaseGraph<MachinePhase<M>>
    where
        MachinePhase<M>: Ord + fmt::Debug,
        M::Event: fmt::Debug,
    {
        PhaseGraph::from_machine_with_key::<M, _, K, _>(
            &self.init,
            &self.ctx,
            self.assumed_events(),
            max_states,
            &self.state_key,
        )
    }
}

/// Trace replay, shared by keyed and unkeyed proofs.
impl<M, F, KF> Proof<M, F, KF>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    /// The event generator restricted to events every [`RuleSet::assume`] predicate admits,
    /// matching what verification explores.
    fn assumed_events(&self) -> impl Fn(&M::State) -> Vec<M::Event> + '_ {
        |state| {
            let mut events = (self.events)(state);
            events.retain(|event| self.rules.check_assumptions(state, event));
            events
        }
    }

    /// Replay `trace` from this verifier's initial state, checking initial invariants and every
    /// step's rules.
    ///
    /// Returns the final state together with all effects emitted along the trace, or
    /// the first [`Violation`] carrying the exact prefix trace that failed.
    ///
    /// # Example
    ///
    /// ```
    /// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
    /// # use count::*;
    /// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
    /// use spectre::verify::{Proof, RuleSet};
    ///
    /// let rules = RuleSet::<Count>::new().invariant("below_three", |s| s.0 < 3);
    /// let proof = Proof::new(N(0), |_| vec![1, 2], rules);
    ///
    /// assert_eq!(proof.replay(&[1, 1]).unwrap().state, N(2));
    /// assert_eq!(proof.replay(&[1, 2]).unwrap_err().rule, "below_three");
    /// ```
    pub fn replay(&self, trace: &[M::Event]) -> Result<ReplayOutcome<M>, Box<Violation<M>>> {
        self.replay_from(&self.init, trace)
    }

    /// Replay `trace` from an alternate initial state `init`, checking initial invariants and
    /// every step's rules.
    pub fn replay_from(
        &self,
        init: &M::State,
        trace: &[M::Event],
    ) -> Result<ReplayOutcome<M>, Box<Violation<M>>> {
        let mut effects = Vec::new();
        let state = self
            .rules
            .replay(init, trace, &self.ctx, |fx| effects.extend(fx))?;
        Ok(ReplayOutcome { state, effects })
    }
}
