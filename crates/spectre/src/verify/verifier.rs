use core::fmt;
use core::hash::Hash;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::graph::{DEFAULT_MAX_STATES, PhaseGraph};
use crate::{HasPhase, Machine, MachinePhase, StepOutcome};

use super::{RuleSet, VerifyConfig, VerifyResult, Violation, engine};

static NEXT_RUNNER_ID: AtomicU64 = AtomicU64::new(1);

/// Output of a checked trace replay via [`Verifier::replay`] or [`Verifier::replay_from`].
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

/// Result of a non-mutating [`Runner::preview`] evaluation.
///
/// Execute external I/O for [`Preview::effects`], then pass this handle to
/// [`Runner::commit`] so the runner verifies the preview is not stale,
/// advances its state, and records [`Preview::event`] in its trace history.
pub struct Preview<M: Machine> {
    /// `true` if [`Machine::transition`] accepted the event (`Some(...)`),
    /// `false` if it rejected the event (`None`).
    pub accepted: bool,
    /// Event that was evaluated.
    pub event: M::Event,
    /// Resulting machine state if committed.
    pub next: M::State,
    /// Effects emitted during the previewed transition.
    pub effects: Vec<M::Effect>,
    /// Runner revision at the time `preview` was computed.
    pub revision: u64,
    runner_id: u64,
}

impl<M: Machine> Clone for Preview<M> {
    fn clone(&self) -> Self {
        Self {
            accepted: self.accepted,
            event: self.event.clone(),
            next: self.next.clone(),
            effects: self.effects.clone(),
            revision: self.revision,
            runner_id: self.runner_id,
        }
    }
}

impl<M: Machine> PartialEq for Preview<M>
where
    M::Event: PartialEq,
    M::Effect: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.accepted == other.accepted
            && self.event == other.event
            && self.next == other.next
            && self.effects == other.effects
            && self.revision == other.revision
            && self.runner_id == other.runner_id
    }
}

impl<M: Machine> Eq for Preview<M>
where
    M::Event: Eq,
    M::Effect: Eq,
{
}

impl<M: Machine> fmt::Debug for Preview<M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
    M::Effect: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Preview")
            .field("accepted", &self.accepted)
            .field("event", &self.event)
            .field("next", &self.next)
            .field("effects", &self.effects)
            .field("revision", &self.revision)
            .field("runner_id", &self.runner_id)
            .finish()
    }
}

/// Default maximum number of events retained in a [`Runner`]'s trace history.
///
/// Bounded by default so long-running production daemons cannot leak memory unboundedly.
/// Pass `.with_history_limit(0)` to disable history recording completely.
pub const DEFAULT_RUNNER_HISTORY_LIMIT: usize = 1024;

/// Stateful, rule-checked runner for stepping through a [`Machine`] one event at a time.
///
/// Every transition checks pre-conditions, post-conditions, and invariants against `rules`.
/// When a step fails, the runner's state and trace are left unchanged and the returned
/// [`Violation`] carries the retained trace including the failing event.
///
/// Trace history is bounded to [`DEFAULT_RUNNER_HISTORY_LIMIT`] events by default; call
/// [`Runner::with_history_limit`] with `0` to disable history recording for long-running
/// production daemons.
///
/// # Example
///
/// ```
/// use spectre::{HasPhase, Machine};
/// use spectre::verify::{RuleSet, Verifier};
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// struct Counter(u8);
///
/// impl HasPhase for Counter {
///     type Phase = bool;
///     fn phase(&self) -> bool { self.0 >= 3 }
/// }
///
/// struct CounterMachine;
/// impl Machine for CounterMachine {
///     type State = Counter;
///     type Event = ();
///     type Effect = ();
///     type Ctx = ();
///
///     fn transition(s: &Counter, _: &(), _: &()) -> Option<(Counter, Vec<()>)> {
///         Some((Counter(s.0 + 1), vec![]))
///     }
/// }
///
/// let rules = RuleSet::<CounterMachine>::new()
///     .invariant("under_cap", |s| s.0 <= 2);
/// let verifier = Verifier::new(Counter(0), |_| vec![()], rules);
///
/// let mut runner = verifier.runner().expect("init valid");
/// runner.step(()).expect("0 -> 1");
/// runner.step(()).expect("1 -> 2");
/// assert!(runner.step(()).is_err());
/// assert_eq!(runner.state(), &Counter(2));
/// ```
pub struct Runner<'a, M: Machine> {
    state: M::State,
    ctx: &'a M::Ctx,
    rules: &'a RuleSet<M>,
    trace: Vec<M::Event>,
    history_limit: usize,
    revision: u64,
    runner_id: u64,
}

impl<M: Machine> fmt::Debug for Runner<'_, M>
where
    M::State: fmt::Debug,
    M::Event: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Runner")
            .field("state", &self.state)
            .field("trace", &self.trace)
            .field("history_limit", &self.history_limit)
            .field("revision", &self.revision)
            .field("runner_id", &self.runner_id)
            .finish_non_exhaustive()
    }
}

impl<'a, M: Machine> Runner<'a, M> {
    /// Construct a new checked runner from `init`, verifying initial invariants immediately.
    pub fn new(
        init: M::State,
        ctx: &'a M::Ctx,
        rules: &'a RuleSet<M>,
    ) -> Result<Self, Box<Violation<M>>> {
        rules.check_invariants(&init)?;
        Ok(Self {
            state: init,
            ctx,
            rules,
            trace: Vec::new(),
            history_limit: DEFAULT_RUNNER_HISTORY_LIMIT,
            revision: 0,
            runner_id: NEXT_RUNNER_ID.fetch_add(1, Ordering::Relaxed),
        })
    }

    /// Configure the maximum number of applied events retained in [`Runner::trace`].
    ///
    /// Pass `0` to disable history recording completely (recommended for long-running
    /// production daemons). When `limit > 0`, older events are evicted from the front
    /// so memory stays bounded to at most `limit` events.
    #[must_use]
    pub fn with_history_limit(mut self, limit: usize) -> Self {
        self.history_limit = limit;
        if self.trace.len() > limit {
            let excess = self.trace.len() - limit;
            self.trace.drain(..excess);
        }
        self
    }

    fn record_event(&mut self, event: M::Event) {
        if self.history_limit > 0 {
            if self.trace.len() >= self.history_limit {
                let excess = self.trace.len() - self.history_limit + 1;
                self.trace.drain(..excess);
            }
            self.trace.push(event);
        }
    }

    /// Evaluate `event` against `self.state` and `self.rules` WITHOUT mutating
    /// `self.state` or recording history.
    ///
    /// Intended for transactional I/O workflows: call `preview(&event)`, execute the
    /// returned `preview.effects`, and only call [`Runner::commit`] once I/O succeeds.
    ///
    /// If [`Machine::transition`] returns `None` (rejected event) and all rules pass,
    /// this returns `Ok(Preview)` with `next == self.state` and empty `effects`.
    /// The returned [`Preview`] is tied to the runner's current revision and becomes
    /// stale if any `step`, `commit`, or `rollback` occurs before [`Runner::commit`].
    pub fn preview(&self, event: &M::Event) -> Result<Preview<M>, Box<Violation<M>>> {
        match self.rules.check_step(&self.state, event, self.ctx) {
            Ok(Some((next, effects))) => Ok(Preview {
                accepted: true,
                event: event.clone(),
                next,
                effects,
                revision: self.revision,
                runner_id: self.runner_id,
            }),
            Ok(None) => Ok(Preview {
                accepted: false,
                event: event.clone(),
                next: self.state.clone(),
                effects: Vec::new(),
                revision: self.revision,
                runner_id: self.runner_id,
            }),
            Err(mut violation) => {
                let mut full_trace = Vec::with_capacity(self.trace.len() + 1);
                full_trace.extend_from_slice(&self.trace);
                full_trace.push(event.clone());
                violation.trace = full_trace;
                Err(violation)
            }
        }
    }

    /// Commit a previously previewed transition after side effects / I/O succeed.
    ///
    /// Advances `self.state`, increments the internal revision, and records
    /// `preview.event` in `self.trace` (including rejected events where
    /// [`Machine::transition`] returned `None`, subject to `history_limit`).
    /// Note that `self.trace` only reflects retained events since `init`, the last
    /// [`Runner::rollback`], or the most recent `history_limit` eviction.
    ///
    /// # Panics
    ///
    /// Panics if `preview` belongs to a different [`Runner`] or is stale (i.e. another
    /// `commit`, `step`, or `rollback` occurred since [`Runner::preview`] was called).
    pub fn commit(&mut self, preview: Preview<M>) {
        assert_eq!(
            preview.runner_id, self.runner_id,
            "cannot commit Preview from a different Runner (preview runner_id {}, runner_id {})",
            preview.runner_id, self.runner_id
        );
        assert_eq!(
            preview.revision, self.revision,
            "cannot commit stale Preview (preview revision {}, runner revision {})",
            preview.revision, self.revision
        );
        self.state = preview.next;
        self.revision = self.revision.wrapping_add(1);
        self.record_event(preview.event);
    }

    /// Roll back `self.state` to a previously saved state snapshot, clearing the
    /// recorded trace history and invalidating any outstanding [`Preview`] handles
    /// so subsequent traces and violation counterexamples never contain undone events.
    ///
    /// This only restores in-memory machine state and resets `self.trace`; it does
    /// not undo external side effects already executed.
    pub fn rollback(&mut self, prev: M::State) {
        self.state = prev;
        self.trace.clear();
        self.revision = self.revision.wrapping_add(1);
    }

    /// Validate all registered state invariants against `state`.
    pub fn validate(&self, state: &M::State) -> Result<(), Box<Violation<M>>> {
        self.rules.check_invariants(state)
    }

    /// Apply `event` through `rules.check_step`.
    ///
    /// On success, advances `self.state`, appends `event` to `self.trace` (subject to
    /// `history_limit`), and returns the resulting [`StepOutcome`]. On failure, leaves
    /// `self.state` and `self.trace` unchanged and returns the [`Violation`] with the
    /// retained trace including `event`.
    pub fn step(&mut self, event: M::Event) -> Result<StepOutcome<M>, Box<Violation<M>>> {
        let outcome = match self.rules.check_step(&self.state, &event, self.ctx) {
            Ok(Some((next, effects))) => {
                self.state = next;
                StepOutcome {
                    accepted: true,
                    effects,
                }
            }
            Ok(None) => StepOutcome {
                accepted: false,
                effects: Vec::new(),
            },
            Err(mut violation) => {
                let mut full_trace = Vec::with_capacity(self.trace.len() + 1);
                full_trace.extend_from_slice(&self.trace);
                full_trace.push(event);
                violation.trace = full_trace;
                return Err(violation);
            }
        };

        self.revision = self.revision.wrapping_add(1);
        self.record_event(event);
        Ok(outcome)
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

    /// Sequence of rule-checked events retained so far (including rejected events
    /// where [`Machine::transition`] returned `None`, which `step` and `commit` still
    /// record).
    ///
    /// Older events are evicted from the front when `history_limit` is exceeded, and
    /// [`Runner::rollback`] clears the trace.
    #[must_use]
    pub fn trace(&self) -> &[M::Event] {
        &self.trace
    }
}

/// Reusable verification harness pairing a [`Machine`]'s initial state, context, event generator, and [`RuleSet`].
///
/// Allows running verification ([`Verifier::verify`]), multi-seed verification,
/// phase-graph extraction, trace replay, and interactive [`Runner`] sessions from a single definition.
///
/// # Example
///
/// ```
/// use spectre::{HasPhase, Machine, VerifyResultExt};
/// use spectre::verify::{RuleSet, Verifier};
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
/// let verifier = Verifier::new(Door::Locked, |_| vec![Event::Unlock, Event::Lock], rules);
/// let report = verifier.verify(100).assert_ok();
/// assert_eq!(report.states_explored, 2);
/// ```
pub struct Verifier<M: Machine, F> {
    init: M::State,
    ctx: M::Ctx,
    events: F,
    rules: RuleSet<M>,
}

impl<M: Machine, F> fmt::Debug for Verifier<M, F>
where
    M::State: fmt::Debug,
    M::Ctx: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("init", &self.init)
            .field("ctx", &self.ctx)
            .field("rules", &self.rules)
            .finish_non_exhaustive()
    }
}

impl<M, F> Verifier<M, F>
where
    M: Machine<Ctx = ()>,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    /// Create a reusable verifier for a context-free (`Ctx = ()`) machine from its initial state,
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

impl<M, F> Verifier<M, F>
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
            rules,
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
        engine::verify(
            core::slice::from_ref(&self.init),
            &self.ctx,
            &self.rules,
            &self.events,
            config.into(),
        )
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
        engine::verify(seeds, &self.ctx, &self.rules, &self.events, config.into())
    }

    /// Extract a [`PhaseGraph`] starting from this verifier's initial state using the default state cap.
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
        PhaseGraph::from_machine::<M, _>(&self.init, &self.ctx, &self.events, max_states)
    }

    /// Replay `trace` from this verifier's initial state, checking initial invariants and every
    /// step's rules.
    ///
    /// Returns the final state together with all effects emitted along the trace, or
    /// the first [`Violation`] carrying the exact prefix trace that failed.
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
        let mut runner = self.runner_from(init.clone())?;
        let mut effects = Vec::new();
        for event in trace {
            let step = runner.step(event.clone())?;
            effects.extend(step.effects);
        }
        Ok(ReplayOutcome {
            state: runner.state,
            effects,
        })
    }

    /// Start a checked [`Runner`] from this verifier's initial state, verifying initial invariants
    /// immediately.
    pub fn runner(&self) -> Result<Runner<'_, M>, Box<Violation<M>>> {
        Runner::new(self.init.clone(), &self.ctx, &self.rules)
    }

    /// Start a checked [`Runner`] from an alternate initial state `init`, verifying initial
    /// invariants immediately.
    pub fn runner_from(&self, init: M::State) -> Result<Runner<'_, M>, Box<Violation<M>>> {
        Runner::new(init, &self.ctx, &self.rules)
    }

    /// Attach a state-abstraction projection function for BFS deduplication.
    ///
    /// During verification and phase-graph extraction, visited states are deduplicated by
    /// `state_key(&state)` instead of hashing the full `M::State`, while transitions, rules,
    /// liveness checks, and counterexample shrinking still run on the full `M::State`.
    #[must_use]
    pub fn state_key<K, KF>(self, state_key: KF) -> KeyedVerifier<M, F, KF>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
    {
        KeyedVerifier {
            verifier: self,
            state_key,
        }
    }
}

/// Reusable [`Verifier`] paired with a state-abstraction projection function `state_key`.
///
/// Created via [`Verifier::state_key`]. Deduplicates visited BFS states using `state_key(&state)`
/// while running transitions, rules, liveness checks, and counterexample shrinking on the
/// full `M::State`.
pub struct KeyedVerifier<M: Machine, F, KF> {
    verifier: Verifier<M, F>,
    state_key: KF,
}

impl<M: Machine, F, KF> fmt::Debug for KeyedVerifier<M, F, KF>
where
    M::State: fmt::Debug,
    M::Ctx: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedVerifier")
            .field("verifier", &self.verifier)
            .finish_non_exhaustive()
    }
}

impl<M, F, KF> KeyedVerifier<M, F, KF>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    /// Verify this keyed verifier starting from its configured initial state.
    ///
    /// Accepts a plain `usize` (exhaustive BFS up to `max_states`), a [`Mode`](super::Mode),
    /// or a full [`VerifyConfig`]. Chain `.assert_ok()` (via [`VerifyResultExt`](super::VerifyResultExt))
    /// in tests to panic on any violation, non-exhaustive truncation, or lint warning.
    pub fn verify<K>(&self, config: impl Into<VerifyConfig>) -> VerifyResult<M>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
    {
        engine::verify_with_key(
            core::slice::from_ref(&self.verifier.init),
            &self.verifier.ctx,
            &self.verifier.rules,
            &self.verifier.events,
            config.into(),
            &self.state_key,
        )
    }

    /// Verify this keyed verifier starting from one or more initial `seeds`.
    pub fn verify_from_seeds<K>(
        &self,
        seeds: &[M::State],
        config: impl Into<VerifyConfig>,
    ) -> VerifyResult<M>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
        M::Event: fmt::Debug,
        M::Effect: fmt::Debug,
    {
        engine::verify_with_key(
            seeds,
            &self.verifier.ctx,
            &self.verifier.rules,
            &self.verifier.events,
            config.into(),
            &self.state_key,
        )
    }

    /// Extract a [`PhaseGraph`] starting from this verifier's initial state using the default
    /// state cap, deduplicating visited states by `state_key`.
    #[must_use]
    pub fn graph<K>(&self) -> PhaseGraph<MachinePhase<M>>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
        MachinePhase<M>: Ord + fmt::Debug,
        M::Event: fmt::Debug,
    {
        self.graph_bounded(DEFAULT_MAX_STATES)
    }

    /// Extract a [`PhaseGraph`] starting from this verifier's initial state, exploring at most
    /// `max_states` abstract states deduplicated by `state_key`.
    #[must_use]
    pub fn graph_bounded<K>(&self, max_states: usize) -> PhaseGraph<MachinePhase<M>>
    where
        K: Eq + Hash,
        KF: Fn(&M::State) -> K,
        MachinePhase<M>: Ord + fmt::Debug,
        M::Event: fmt::Debug,
    {
        PhaseGraph::from_machine_with_key::<M, _, K, _>(
            &self.verifier.init,
            &self.verifier.ctx,
            &self.verifier.events,
            max_states,
            &self.state_key,
        )
    }

    /// Replay `trace` from this verifier's initial state, checking initial invariants and every
    /// step's rules.
    pub fn replay(&self, trace: &[M::Event]) -> Result<ReplayOutcome<M>, Box<Violation<M>>> {
        self.verifier.replay(trace)
    }

    /// Replay `trace` from an alternate initial state `init`, checking initial invariants and
    /// every step's rules.
    pub fn replay_from(
        &self,
        init: &M::State,
        trace: &[M::Event],
    ) -> Result<ReplayOutcome<M>, Box<Violation<M>>> {
        self.verifier.replay_from(init, trace)
    }

    /// Start a checked [`Runner`] from this verifier's initial state, verifying initial invariants
    /// immediately.
    pub fn runner(&self) -> Result<Runner<'_, M>, Box<Violation<M>>> {
        self.verifier.runner()
    }

    /// Start a checked [`Runner`] from an alternate initial state `init`, verifying initial
    /// invariants immediately.
    pub fn runner_from(&self, init: M::State) -> Result<Runner<'_, M>, Box<Violation<M>>> {
        self.verifier.runner_from(init)
    }
}
