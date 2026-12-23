//! Production state-machine drivers for verified [`Machine`] implementations.
//!
//! Spectre separates the **verified pure core** ([`Machine::transition`]) from the
//! **unverified runtime shell** (I/O, observation, timers, and effect execution):
//!
//! - [`Driver`]: zero-dependency synchronous (`dispatch`, `run`, `drive`) and runtime-agnostic
//!   async (`run_async`) event/effect loop.
//! - [`Actor`]: zero-dependency runtime-agnostic [`core::future::IntoFuture`] pairing a [`Driver`]
//!   with an async event source and async effect handler (`.await` directly or spawn onto any
//!   async runtime with zero hidden spawning).
//! - [`ReconcileDriver`]: zero-dependency Kubernetes-style `Observe -> Verified Transition -> Act`
//!   reconciliation loop with bounded effect steps and bounded rounds.
//! - `TokioDriver` (enabled with the `tokio` feature): async Tokio channel + periodic tick loop.

use core::fmt;
use core::future::{Future, IntoFuture};
use core::pin::Pin;
use std::collections::VecDeque;

use crate::Machine;

#[cfg(feature = "tokio")]
pub use crate::tokio_driver::TokioDriver;

/// Default upper bound on effect-triggered follow-up events per reconciliation cycle.
pub const DEFAULT_MAX_EFFECT_STEPS: usize = 1_000;

/// Errors returned by bounded driver loops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverError {
    /// Effect-driven follow-up events exceeded the configured `max_effect_steps` bound.
    MaxEffectStepsExceeded {
        /// Configured maximum number of effect-driven follow-up steps.
        max_steps: usize,
    },
    /// Reconciliation rounds exceeded the configured `max_rounds` bound without becoming idle.
    MaxRoundsExceeded {
        /// Configured maximum number of reconciliation rounds.
        max_rounds: usize,
    },
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaxEffectStepsExceeded { max_steps } => write!(
                f,
                "driver exceeded max_effect_steps ({max_steps}); possible runaway effect cycle"
            ),
            Self::MaxRoundsExceeded { max_rounds } => write!(
                f,
                "reconcile_until_idle exceeded max_rounds ({max_rounds}) without becoming idle"
            ),
        }
    }
}

impl std::error::Error for DriverError {}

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

/// Production state-machine driver with zero external dependencies.
///
/// Wraps a verified [`Machine`]'s current state and read-only context, providing
/// synchronous (`dispatch`, `run`, `drive`) and runtime-agnostic asynchronous (`run_async`)
/// event/effect loops.
pub struct Driver<M: Machine> {
    state: M::State,
    ctx: M::Ctx,
}

impl<M: Machine> Driver<M> {
    /// Creates a new driver initialized at `state` with read-only context `ctx`.
    pub fn new(state: M::State, ctx: M::Ctx) -> Self {
        Self { state, ctx }
    }

    /// Returns a reference to the current machine state.
    pub fn state(&self) -> &M::State {
        &self.state
    }

    /// Returns a mutable reference to the current machine state.
    pub fn state_mut(&mut self) -> &mut M::State {
        &mut self.state
    }

    /// Returns a reference to the machine context.
    pub fn ctx(&self) -> &M::Ctx {
        &self.ctx
    }

    /// Returns a mutable reference to the machine context.
    pub fn ctx_mut(&mut self) -> &mut M::Ctx {
        &mut self.ctx
    }

    /// Consumes the driver and returns the final machine state.
    pub fn into_state(self) -> M::State {
        self.state
    }

    /// Returns the coarse phase projection of the current state.
    pub fn phase(&self) -> M::Phase {
        M::phase(&self.state)
    }

    /// Returns `true` when the current state is terminal.
    pub fn is_terminal(&self) -> bool {
        M::is_terminal(&self.state)
    }

    /// Applies a single event, advances the internal state, and returns emitted effects.
    pub fn dispatch(&mut self, event: &M::Event) -> Vec<M::Effect> {
        let (next, effects) = M::transition(&self.state, event, &self.ctx);
        self.state = next;
        effects
    }

    /// Drives `event` and any follow-up events produced by `handle_effect` until
    /// the queue drains or the machine reaches a terminal state.
    pub fn run<E, F>(&mut self, event: M::Event, mut handle_effect: F) -> Result<(), E>
    where
        F: FnMut(M::Effect) -> Result<Vec<M::Event>, E>,
    {
        let mut queue = VecDeque::new();
        queue.push_back(event);

        while let Some(ev) = queue.pop_front() {
            if self.is_terminal() {
                break;
            }
            let effects = self.dispatch(&ev);
            for effect in effects {
                let follow_ups = handle_effect(effect)?;
                queue.extend(follow_ups);
            }
        }

        Ok(())
    }

    /// Infallible shorthand for [`Self::run`]: drives `event` and any follow-up events
    /// returned by `handle_effect` (e.g. `Option<M::Event>`, `Vec<M::Event>`, or `[M::Event; N]`)
    /// until the queue drains or the machine reaches a terminal state.
    pub fn drive<I, F>(&mut self, event: M::Event, mut handle_effect: F)
    where
        I: IntoIterator<Item = M::Event>,
        F: FnMut(M::Effect) -> I,
    {
        let mut queue = VecDeque::new();
        queue.push_back(event);

        while let Some(ev) = queue.pop_front() {
            if self.is_terminal() {
                break;
            }
            for effect in self.dispatch(&ev) {
                queue.extend(handle_effect(effect));
            }
        }
    }

    /// Runtime-agnostic async variant of [`Self::run`].
    ///
    /// Drives `event` and any follow-up events produced by awaiting `handle_effect`
    /// until the queue drains or the machine reaches a terminal state.
    pub async fn run_async<E, F, Fut>(
        &mut self,
        event: M::Event,
        mut handle_effect: F,
    ) -> Result<(), E>
    where
        F: FnMut(M::Effect) -> Fut,
        Fut: Future<Output = Result<Vec<M::Event>, E>>,
    {
        let mut queue = VecDeque::new();
        queue.push_back(event);

        while let Some(ev) = queue.pop_front() {
            if self.is_terminal() {
                break;
            }
            let effects = self.dispatch(&ev);
            for effect in effects {
                let follow_ups = handle_effect(effect).await?;
                queue.extend(follow_ups);
            }
        }

        Ok(())
    }

    /// Pairs this driver with an async event source and async effect handler,
    /// returning a zero-dependency [`Actor`] that implements [`core::future::IntoFuture`].
    pub fn into_actor<NextEv, HandleFx>(
        self,
        next_event: NextEv,
        handle_effect: HandleFx,
    ) -> Actor<M, NextEv, HandleFx> {
        Actor {
            driver: self,
            next_event,
            handle_effect,
        }
    }
}

/// A live state-machine actor pairing a verified [`Machine`] (via [`Driver`])
/// with an async event source and async effect handler.
///
/// Implements [`core::future::IntoFuture`] so it can be `.await`ed directly
/// or spawned onto any async runtime (`tokio::spawn(actor.into_future())`,
/// `smol::spawn(...)`, etc.) with zero hidden spawning.
pub struct Actor<M: Machine, NextEv, HandleFx> {
    driver: Driver<M>,
    next_event: NextEv,
    handle_effect: HandleFx,
}

impl<M: Machine, NextEv, HandleFx> Actor<M, NextEv, HandleFx> {
    /// Creates a new actor initialized at `initial_state` with read-only context `ctx`,
    /// async event source `next_event`, and async effect handler `handle_effect`.
    pub fn new(
        initial_state: M::State,
        ctx: M::Ctx,
        next_event: NextEv,
        handle_effect: HandleFx,
    ) -> Self {
        Self {
            driver: Driver::new(initial_state, ctx),
            next_event,
            handle_effect,
        }
    }

    /// Returns a reference to the current machine state.
    pub fn state(&self) -> &M::State {
        self.driver.state()
    }

    /// Returns a reference to the underlying [`Driver`].
    pub fn driver(&self) -> &Driver<M> {
        &self.driver
    }

    /// Returns a mutable reference to the underlying [`Driver`].
    pub fn driver_mut(&mut self) -> &mut Driver<M> {
        &mut self.driver
    }

    /// Consumes the actor and returns the underlying [`Driver`].
    pub fn into_driver(self) -> Driver<M> {
        self.driver
    }

    /// Drives the actor loop until the machine reaches a terminal state or
    /// `next_event` returns `None`.
    pub async fn run<E, EvFut, FxFut>(mut self) -> Result<M::State, E>
    where
        NextEv: FnMut(&M::State) -> EvFut,
        EvFut: Future<Output = Option<M::Event>>,
        HandleFx: FnMut(M::Effect) -> FxFut,
        FxFut: Future<Output = Result<Vec<M::Event>, E>>,
    {
        while !self.driver.is_terminal() {
            let next_fut = (self.next_event)(self.driver.state());
            let Some(event) = next_fut.await else {
                break;
            };
            self.driver
                .run_async(event, &mut self.handle_effect)
                .await?;
        }
        Ok(self.driver.into_state())
    }
}

impl<M, NextEv, EvFut, HandleFx, FxFut, E> IntoFuture for Actor<M, NextEv, HandleFx>
where
    M: Machine + 'static,
    M::State: Send + 'static,
    M::Ctx: Send + 'static,
    M::Event: Send + 'static,
    M::Effect: Send + 'static,
    NextEv: FnMut(&M::State) -> EvFut + Send + 'static,
    EvFut: Future<Output = Option<M::Event>> + Send + 'static,
    HandleFx: FnMut(M::Effect) -> FxFut + Send + 'static,
    FxFut: Future<Output = Result<Vec<M::Event>, E>> + Send + 'static,
    E: Send + 'static,
{
    type Output = Result<M::State, E>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}

/// Zero-dependency reconciliation driver for Kubernetes-style control loops
/// (`Observe -> Verified Transition -> Act`).
///
/// Wraps [`Driver`] and adds a bounded `observe` / `handle_effect` loop with
/// `max_effect_steps` protection against runaway effect cycles.
pub struct ReconcileDriver<M: Machine> {
    driver: Driver<M>,
    max_effect_steps: usize,
}

impl<M: Machine> ReconcileDriver<M> {
    /// Creates a new reconciliation driver initialized at `initial_state` with context `ctx`.
    ///
    /// Defaults `max_effect_steps` to [`DEFAULT_MAX_EFFECT_STEPS`] (`1_000`).
    pub fn new(initial_state: M::State, ctx: M::Ctx) -> Self {
        Self {
            driver: Driver::new(initial_state, ctx),
            max_effect_steps: DEFAULT_MAX_EFFECT_STEPS,
        }
    }

    /// Configures the maximum number of effect-triggered follow-up events permitted
    /// within a single reconciliation cycle.
    pub fn with_max_effect_steps(mut self, max_effect_steps: usize) -> Self {
        self.max_effect_steps = max_effect_steps;
        self
    }

    /// Returns a reference to the current machine state.
    pub fn state(&self) -> &M::State {
        self.driver.state()
    }

    /// Returns a mutable reference to the current machine state.
    pub fn state_mut(&mut self) -> &mut M::State {
        self.driver.state_mut()
    }

    /// Returns a reference to the machine context.
    pub fn ctx(&self) -> &M::Ctx {
        self.driver.ctx()
    }

    /// Returns a mutable reference to the machine context.
    pub fn ctx_mut(&mut self) -> &mut M::Ctx {
        self.driver.ctx_mut()
    }

    /// Returns the coarse phase projection of the current state.
    pub fn phase(&self) -> M::Phase {
        self.driver.phase()
    }

    /// Returns `true` when the current state is terminal.
    pub fn is_terminal(&self) -> bool {
        self.driver.is_terminal()
    }

    /// Consumes the driver and returns the current machine state.
    pub fn into_state(self) -> M::State {
        self.driver.into_state()
    }

    /// Executes a single `Observe -> Verified Transition -> Act` reconciliation cycle.
    ///
    /// Returns [`ReconcileOutcome::Idle`] if the machine is already terminal or
    /// `observe` returns `None`. Otherwise dispatches the observed event and drains
    /// any follow-up events produced by `handle_effect` up to `max_effect_steps`.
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
            if self.is_terminal() {
                break;
            }
            let effects = self.driver.dispatch(&ev);
            transitions += 1;

            for effect in effects {
                effects_handled += 1;
                if let Some(follow_up) = handle_effect(effect) {
                    if !self.is_terminal() {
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
