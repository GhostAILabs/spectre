//! Layer 1 driver utilities composed strictly on top of [`crate::core::driver`].
//!
//! - [`FnDriver`] / [`fn_driver`]: closure-based [`Driver`] adapter.
//! - [`ReconcileDriver`] / [`ReconcileOutcome`]: bounded Kubernetes-style
//!   `Observe -> Verified Transition -> Act` reconciliation loop built on [`Actor::standalone`]
//!   and [`Actor::step`].

use core::fmt;
use core::future::Future;
use std::collections::VecDeque;

use crate::core::driver::{Actor, DEFAULT_MAX_EFFECT_STEPS, Driver, DriverError};
use crate::{Machine, MachinePhase};

/// Closure-based [`Driver`] constructed with [`fn_driver`].
pub struct FnDriver<NextEv, HandleFx> {
    next_event: NextEv,
    handle_effect: HandleFx,
}

/// Constructs a [`FnDriver`] from an async event source closure and an async effect handler closure.
///
/// # Example
///
/// ```
/// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
/// # use count::*;
/// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
/// use spectre::Actor;
/// use spectre::driver::fn_driver;
///
/// let mut events = vec![1, 2].into_iter();
/// let driver = fn_driver(
///     move |_state: &N| {
///         let next = events.next();
///         async move { next }
///     },
///     |_effect: u8| async { Ok::<_, std::io::Error>(Vec::<u8>::new()) },
/// );
/// let mut actor = Actor::<Count, _>::new(N(0), (), driver);
///
/// // Any executor works; `Actor` never spawns on its own.
/// let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
/// assert_eq!(rt.block_on(actor.run()).unwrap(), &N(3));
/// ```
pub fn fn_driver<NextEv, HandleFx>(
    next_event: NextEv,
    handle_effect: HandleFx,
) -> FnDriver<NextEv, HandleFx> {
    FnDriver {
        next_event,
        handle_effect,
    }
}

impl<M, NextEv, EvFut, HandleFx, FxFut, E> Driver<M> for FnDriver<NextEv, HandleFx>
where
    M: Machine,
    NextEv: FnMut(&M::State) -> EvFut + Send,
    EvFut: Future<Output = Option<M::Event>> + Send,
    HandleFx: FnMut(M::Effect) -> FxFut + Send,
    FxFut: Future<Output = Result<Vec<M::Event>, E>> + Send,
{
    type Error = E;

    fn next_event(&mut self, state: &M::State) -> impl Future<Output = Option<M::Event>> + Send {
        (self.next_event)(state)
    }

    fn handle(
        &mut self,
        effect: M::Effect,
    ) -> impl Future<Output = Result<Vec<M::Event>, Self::Error>> + Send {
        (self.handle_effect)(effect)
    }
}

/// Outcome of a single [`ReconcileDriver::reconcile_once`] cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// Nothing to do: the machine is already terminal or `observe` returned `None`.
    Idle,
    /// At least one verified transition ran during this reconciliation cycle.
    Reconciled {
        /// Number of state transitions applied in this cycle.
        transitions: usize,
        /// Number of emitted effects passed to `handle_effect` in this cycle.
        effects_handled: usize,
    },
}

/// Zero-dependency reconciliation driver for Kubernetes-style control loops
/// (`Observe -> Verified Transition -> Act`).
///
/// Wraps a standalone [`Actor`] and adds a bounded `observe` / `handle_effect` loop with
/// `max_effect_steps` protection against runaway effect cycles.
///
/// # Example
///
/// ```
/// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
/// # use count::*;
/// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
/// use spectre::driver::ReconcileDriver;
///
/// let mut driver = ReconcileDriver::<Count>::new(N(0), ());
/// let mut applied = Vec::new();
/// // Observe drift from the desired `N(3)`, take one verified step, act on its effect.
/// let rounds = driver
///     .reconcile_until_idle(
///         10,
///         |s| (s.0 < 3).then_some(1),
///         |effect| {
///             applied.push(effect);
///             None
///         },
///     )
///     .unwrap();
/// assert_eq!((rounds, driver.state()), (3, &N(3)));
/// assert_eq!(applied, [1, 2, 3]);
/// ```
pub struct ReconcileDriver<M: Machine> {
    actor: Actor<M>,
    max_effect_steps: usize,
}

impl<M: Machine> fmt::Debug for ReconcileDriver<M>
where
    M::State: fmt::Debug,
    M::Ctx: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReconcileDriver")
            .field("actor", &self.actor)
            .finish()
    }
}

impl<M: Machine> ReconcileDriver<M> {
    /// Creates a new reconciliation driver initialized at `initial_state` with context `ctx`.
    ///
    /// Defaults `max_effect_steps` to [`DEFAULT_MAX_EFFECT_STEPS`] (`1_000`).
    pub fn new(initial_state: M::State, ctx: M::Ctx) -> Self {
        Self {
            actor: Actor::standalone(initial_state, ctx),
            max_effect_steps: DEFAULT_MAX_EFFECT_STEPS,
        }
    }

    /// Configures the maximum number of effect-triggered follow-up events permitted
    /// within a single reconciliation cycle.
    ///
    /// # Example
    ///
    /// ```
    /// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
    /// # use count::*;
    /// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
    /// use spectre::DriverError;
    /// use spectre::driver::ReconcileDriver;
    ///
    /// let mut driver = ReconcileDriver::<Count>::new(N(0), ()).with_max_effect_steps(4);
    /// // A handler that answers every effect with another event never settles.
    /// let err = driver.reconcile_once(|_| Some(0), |_| Some(0)).unwrap_err();
    /// assert_eq!(err, DriverError::MaxEffectStepsExceeded { max_steps: 4 });
    /// ```
    pub fn with_max_effect_steps(mut self, max_effect_steps: usize) -> Self {
        self.max_effect_steps = max_effect_steps;
        self.actor = self.actor.with_max_effect_steps(max_effect_steps);
        self
    }

    /// Returns a reference to the current machine state.
    pub fn state(&self) -> &M::State {
        self.actor.state()
    }

    /// Returns a reference to the machine context.
    pub fn ctx(&self) -> &M::Ctx {
        self.actor.ctx()
    }

    /// Returns a mutable reference to the machine context.
    pub fn ctx_mut(&mut self) -> &mut M::Ctx {
        self.actor.ctx_mut()
    }

    /// Returns the coarse phase projection of the current state.
    pub fn phase(&self) -> MachinePhase<M> {
        self.actor.phase()
    }

    /// Returns `true` when the current state is terminal.
    pub fn is_terminal(&self) -> bool {
        self.actor.is_terminal()
    }

    /// Consumes the driver and returns the current machine state.
    pub fn into_state(self) -> M::State {
        self.actor.into_state()
    }

    /// Executes a single `Observe -> Verified Transition -> Act` reconciliation cycle.
    ///
    /// Returns [`ReconcileOutcome::Idle`] if the machine is already terminal or
    /// `observe` returns `None`. Otherwise dispatches the observed event and drains
    /// any follow-up events produced by `handle_effect` up to `max_effect_steps`.
    ///
    /// State advances *before* effects execute; if `max_effect_steps` is exceeded,
    /// remaining follow-up events are halted and `Err(DriverError::MaxEffectStepsExceeded)`
    /// is returned with the driver in the post-transition state.
    ///
    /// # Example
    ///
    /// ```
    /// # mod count { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/count.rs")); }
    /// # use count::*;
    /// // `Count`: state `N(u8)`, `u8` increment events, emits the new value, terminal at `N(3)`.
    /// use spectre::driver::{ReconcileDriver, ReconcileOutcome};
    ///
    /// let mut driver = ReconcileDriver::<Count>::new(N(0), ());
    /// // The handler answers the first effect with one follow-up event.
    /// let outcome = driver.reconcile_once(|_| Some(1), |effect| (effect == 1).then_some(2)).unwrap();
    /// assert_eq!(outcome, ReconcileOutcome::Reconciled { transitions: 2, effects_handled: 2 });
    ///
    /// // `N(3)` is terminal, so `observe` is not even consulted.
    /// assert_eq!(driver.reconcile_once(|_| Some(1), |_| None).unwrap(), ReconcileOutcome::Idle);
    /// ```
    pub fn reconcile_once(
        &mut self,
        observe: impl FnOnce(&M::State) -> Option<M::Event>,
        mut handle_effect: impl FnMut(M::Effect) -> Option<M::Event>,
    ) -> Result<ReconcileOutcome, DriverError> {
        if self.is_terminal() {
            return Ok(ReconcileOutcome::Idle);
        }
        let Some(event) = observe(self.state()) else {
            return Ok(ReconcileOutcome::Idle);
        };
        self.reconcile_event(event, &mut handle_effect)
    }

    /// Runs bounded `Observe -> Verified Transition -> Act` rounds until `observe`
    /// returns `None` or the machine reaches a terminal state.
    ///
    /// Returns the number of reconciliation rounds executed, or
    /// [`DriverError::MaxRoundsExceeded`] if work remains after `max_rounds` rounds.
    pub fn reconcile_until_idle(
        &mut self,
        max_rounds: usize,
        mut observe: impl FnMut(&M::State) -> Option<M::Event>,
        mut handle_effect: impl FnMut(M::Effect) -> Option<M::Event>,
    ) -> Result<usize, DriverError> {
        let mut rounds = 0;
        loop {
            if self.is_terminal() {
                return Ok(rounds);
            }
            let Some(event) = observe(self.state()) else {
                return Ok(rounds);
            };
            if rounds >= max_rounds {
                return Err(DriverError::MaxRoundsExceeded { max_rounds });
            }
            self.reconcile_event(event, &mut handle_effect)?;
            rounds += 1;
        }
    }

    fn reconcile_event(
        &mut self,
        event: M::Event,
        handle_effect: &mut impl FnMut(M::Effect) -> Option<M::Event>,
    ) -> Result<ReconcileOutcome, DriverError> {
        let mut queue = VecDeque::new();
        queue.push_back(event);

        let mut transitions = 0usize;
        let mut effects_handled = 0usize;
        let mut effect_steps = 0usize;

        while let Some(ev) = queue.pop_front() {
            if self.actor.is_terminal() {
                break;
            }
            let outcome = self.actor.step(&ev);
            if !outcome.accepted {
                continue;
            }
            transitions += 1;

            for effect in outcome.effects {
                effects_handled += 1;
                let follow_up = handle_effect(effect);
                if !self.actor.is_terminal() {
                    if let Some(follow_up) = follow_up {
                        if effect_steps >= self.max_effect_steps {
                            return Err(DriverError::MaxEffectStepsExceeded {
                                max_steps: self.max_effect_steps,
                            });
                        }
                        effect_steps += 1;
                        queue.push_back(follow_up);
                    }
                }
            }
        }

        Ok(ReconcileOutcome::Reconciled {
            transitions,
            effects_handled,
        })
    }
}
