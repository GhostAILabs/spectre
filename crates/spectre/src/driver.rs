//! Production state-machine runtime built on 3 concepts:
//!
//! 1. **[`Machine`]** — pure, formally verified state machine (`transition`, `phase`, `is_terminal`).
//! 2. **[`Driver<M>`]** — your unverified I/O struct (e.g. `struct HttpConn { stream: TcpStream }`)
//!    sharing `&mut self` across event production (`next_event`) and effect execution (`handle`).
//!    For closure-based drivers, use [`fn_driver`] ([`FnDriver`]).
//! 3. **[`Actor<M, D>`]** — pairs a [`Machine`] with a [`Driver<M>`] and implements
//!    [`core::future::IntoFuture`], so you can `.await` it directly or spawn it onto *any* async
//!    runtime (`tokio::spawn(actor.into_future())`, `smol::spawn(...)`, etc.) with zero hidden
//!    spawning.
//!
//! For synchronous or single-event driving without a [`Driver<M>`] implementation, use
//! [`Actor::standalone`] (`Actor<M, ()>`), which provides [`Actor::dispatch`], [`Actor::drive`],
//! [`Actor::try_drive`], and [`Actor::run_async`].
//!
//! Additional specialized drivers live in this module:
//! - [`ReconcileDriver`]: zero-dependency Kubernetes-style `Observe -> Verified Transition -> Act`
//!   reconciliation loop with bounded effect steps and bounded rounds.
//! - `TokioDriver` (enabled with the `tokio` feature): async Tokio channel + periodic tick loop.

use core::convert::Infallible;
use core::fmt;
use core::future::{Future, IntoFuture};
use core::pin::Pin;
use std::collections::VecDeque;

use crate::{HasPhase, Machine, MachinePhase};

#[cfg(feature = "tokio")]
pub use crate::tokio_driver::TokioDriver;

/// Default upper bound on effect-triggered follow-up events per event/reconciliation cycle.
pub const DEFAULT_MAX_EFFECT_STEPS: usize = 1_000;

/// Errors returned by bounded driver and actor loops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverError<E = Infallible> {
    /// The underlying [`Driver::handle`] returned an error.
    Driver(E),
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

impl<E: fmt::Display> fmt::Display for DriverError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Driver(err) => write!(f, "driver error: {err}"),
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

impl<E: fmt::Debug + fmt::Display> std::error::Error for DriverError<E> {}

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

/// Unverified I/O driver for a verified [`Machine`].
///
/// Implement `Driver<M>` on your stateful I/O struct (for example a TCP connection,
/// database handle, or message-queue client) so [`Self::next_event`] and [`Self::handle`]
/// share `&mut self` without `Arc<Mutex<_>>` or stream splitting.
pub trait Driver<M: Machine> {
    /// Error type returned when executing an effect fails.
    type Error;

    /// Produces the next event for the machine, or `None` to stop the [`Actor`] cleanly.
    fn next_event(&mut self, state: &M::State) -> impl Future<Output = Option<M::Event>> + Send;

    /// Executes an emitted effect, returning zero or more follow-up events to feed back
    /// into the machine before polling [`Self::next_event`] again.
    fn handle(
        &mut self,
        effect: M::Effect,
    ) -> impl Future<Output = Result<Vec<M::Event>, Self::Error>> + Send;
}

/// Closure-based [`Driver`] constructed with [`fn_driver`].
pub struct FnDriver<NextEv, HandleFx> {
    next_event: NextEv,
    handle_effect: HandleFx,
}

/// Constructs a [`FnDriver`] from an async event source closure and an async effect handler closure.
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

/// A live state-machine actor pairing a verified [`Machine`] with a [`Driver`] (or standalone `()`).
///
/// - Use [`Actor::new(init, ctx, driver)`](Actor::new) to pair a [`Machine`] with an
///   `impl Driver<M>`. `Actor<M, D>` implements [`core::future::IntoFuture`], so you can
///   `.await` it directly or spawn it onto any async runtime (`tokio::spawn(actor.into_future())`)
///   with zero hidden spawning.
/// - Use [`Actor::standalone(init, ctx)`](Actor::standalone) for synchronous or single-event
///   driving (`dispatch`, `drive`, `try_drive`, `run_async`).
pub struct Actor<M: Machine, D = ()> {
    state: M::State,
    ctx: M::Ctx,
    driver: D,
    max_effect_steps: usize,
}

impl<M: Machine, D> Actor<M, D> {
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

    /// Consumes the actor and returns the current machine state.
    pub fn into_state(self) -> M::State {
        self.state
    }

    /// Returns the coarse phase projection of the current state.
    pub fn phase(&self) -> MachinePhase<M> {
        HasPhase::phase(&self.state)
    }

    /// Returns `true` when the current state is terminal.
    pub fn is_terminal(&self) -> bool {
        HasPhase::is_terminal(&self.state)
    }

    /// Configures the maximum number of effect-triggered follow-up events permitted
    /// per incoming event before returning [`DriverError::MaxEffectStepsExceeded`].
    ///
    /// Defaults to [`DEFAULT_MAX_EFFECT_STEPS`] (`1_000`).
    pub fn with_max_effect_steps(mut self, max_effect_steps: usize) -> Self {
        self.max_effect_steps = max_effect_steps;
        self
    }

    /// Returns a reference to the attached driver.
    pub fn driver(&self) -> &D {
        &self.driver
    }

    /// Returns a mutable reference to the attached driver.
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Consumes the actor and returns the attached driver.
    pub fn into_driver(self) -> D {
        self.driver
    }
}

impl<M: Machine> Actor<M, ()> {
    /// Creates a standalone actor (without an attached [`Driver`]) for synchronous or
    /// single-event driving (`dispatch`, `drive`, `try_drive`, `run_async`).
    pub fn standalone(state: M::State, ctx: M::Ctx) -> Self {
        Self {
            state,
            ctx,
            driver: (),
            max_effect_steps: DEFAULT_MAX_EFFECT_STEPS,
        }
    }

    /// Applies a single event, advances the internal state, and returns emitted effects.
    pub fn dispatch(&mut self, event: &M::Event) -> Vec<M::Effect> {
        let (next, effects) = M::transition(&self.state, event, &self.ctx);
        self.state = next;
        effects
    }

    /// Drives `event` and any follow-up events returned by `handle_effect`
    /// (e.g. `Option<M::Event>`, `Vec<M::Event>`, or `[M::Event; N]`) until the queue
    /// drains, the machine reaches a terminal state, or `max_effect_steps` is exceeded.
    pub fn drive<I, F>(&mut self, event: M::Event, mut handle_effect: F) -> Result<(), DriverError>
    where
        I: IntoIterator<Item = M::Event>,
        F: FnMut(M::Effect) -> I,
    {
        drive_bounded_sync::<M, _, Infallible, _>(
            &mut self.state,
            &self.ctx,
            self.max_effect_steps,
            event,
            |effect| Ok(handle_effect(effect)),
        )?;
        Ok(())
    }

    /// Fallibly drives `event` and any follow-up events produced by `handle_effect` until
    /// the queue drains, the machine reaches a terminal state, an effect handler fails,
    /// or `max_effect_steps` is exceeded.
    pub fn try_drive<E, F>(
        &mut self,
        event: M::Event,
        handle_effect: F,
    ) -> Result<(), DriverError<E>>
    where
        F: FnMut(M::Effect) -> Result<Vec<M::Event>, E>,
    {
        drive_bounded_sync::<M, _, E, _>(
            &mut self.state,
            &self.ctx,
            self.max_effect_steps,
            event,
            handle_effect,
        )?;
        Ok(())
    }

    /// Runtime-agnostic async variant of [`Self::try_drive`].
    ///
    /// Drives `event` and any follow-up events produced by awaiting `handle_effect`
    /// until the queue drains, the machine reaches a terminal state, an effect handler
    /// fails, or `max_effect_steps` is exceeded.
    pub async fn run_async<E, F, Fut>(
        &mut self,
        event: M::Event,
        handle_effect: F,
    ) -> Result<(), DriverError<E>>
    where
        F: FnMut(M::Effect) -> Fut,
        Fut: Future<Output = Result<Vec<M::Event>, E>>,
    {
        let mut handler = ClosureEffectHandler(handle_effect);
        drive_bounded_async::<M, _>(
            &mut self.state,
            &mut self.ctx,
            self.max_effect_steps,
            event,
            &mut handler,
        )
        .await
    }
}

fn drive_bounded_sync<M, I, E, F>(
    state: &mut M::State,
    ctx: &M::Ctx,
    max_effect_steps: usize,
    event: M::Event,
    mut handle_effect: F,
) -> Result<(usize, usize), DriverError<E>>
where
    M: Machine,
    I: IntoIterator<Item = M::Event>,
    F: FnMut(M::Effect) -> Result<I, E>,
{
    let mut queue = VecDeque::new();
    queue.push_back(event);

    let mut transitions = 0usize;
    let mut effects_handled = 0usize;
    let mut effect_steps = 0usize;

    while let Some(ev) = queue.pop_front() {
        if HasPhase::is_terminal(state) {
            break;
        }
        let (next, effects) = M::transition(state, &ev, ctx);
        *state = next;
        transitions += 1;

        for effect in effects {
            effects_handled += 1;
            let follow_ups = handle_effect(effect).map_err(DriverError::Driver)?;
            if !HasPhase::is_terminal(state) {
                for follow_up in follow_ups {
                    if effect_steps >= max_effect_steps {
                        return Err(DriverError::MaxEffectStepsExceeded {
                            max_steps: max_effect_steps,
                        });
                    }
                    effect_steps += 1;
                    queue.push_back(follow_up);
                }
            }
        }
    }

    Ok((transitions, effects_handled))
}

trait AsyncEffectHandler<M: Machine> {
    type Error;

    fn handle_effect(
        &mut self,
        effect: M::Effect,
    ) -> impl Future<Output = Result<Vec<M::Event>, Self::Error>>;
}

struct ClosureEffectHandler<F>(F);

impl<M, E, F, Fut> AsyncEffectHandler<M> for ClosureEffectHandler<F>
where
    M: Machine,
    F: FnMut(M::Effect) -> Fut,
    Fut: Future<Output = Result<Vec<M::Event>, E>>,
{
    type Error = E;

    fn handle_effect(
        &mut self,
        effect: M::Effect,
    ) -> impl Future<Output = Result<Vec<M::Event>, Self::Error>> {
        (self.0)(effect)
    }
}

struct DriverEffectHandler<'a, D>(&'a mut D);

impl<M, D> AsyncEffectHandler<M> for DriverEffectHandler<'_, D>
where
    M: Machine,
    D: Driver<M>,
{
    type Error = D::Error;

    fn handle_effect(
        &mut self,
        effect: M::Effect,
    ) -> impl Future<Output = Result<Vec<M::Event>, Self::Error>> {
        self.0.handle(effect)
    }
}

async fn drive_bounded_async<M, H>(
    state: &mut M::State,
    ctx: &mut M::Ctx,
    max_effect_steps: usize,
    event: M::Event,
    handler: &mut H,
) -> Result<(), DriverError<H::Error>>
where
    M: Machine,
    H: AsyncEffectHandler<M>,
{
    let mut queue = VecDeque::new();
    queue.push_back(event);
    let mut effect_steps = 0usize;

    while let Some(ev) = queue.pop_front() {
        if HasPhase::is_terminal(state) {
            break;
        }
        let (next, effects) = M::transition(state, &ev, ctx);
        *state = next;

        for effect in effects {
            let follow_ups = handler
                .handle_effect(effect)
                .await
                .map_err(DriverError::Driver)?;
            if !HasPhase::is_terminal(state) {
                for follow_up in follow_ups {
                    if effect_steps >= max_effect_steps {
                        return Err(DriverError::MaxEffectStepsExceeded {
                            max_steps: max_effect_steps,
                        });
                    }
                    effect_steps += 1;
                    queue.push_back(follow_up);
                }
            }
        }
    }

    Ok(())
}

impl<M: Machine, D: Driver<M>> Actor<M, D> {
    /// Creates a new actor pairing a verified [`Machine`] (initialized at `state` with
    /// read-only context `ctx`) with an unverified [`Driver`].
    pub fn new(state: M::State, ctx: M::Ctx, driver: D) -> Self {
        Self {
            state,
            ctx,
            driver,
            max_effect_steps: DEFAULT_MAX_EFFECT_STEPS,
        }
    }

    /// Drives the actor loop until the machine reaches a terminal state or
    /// [`Driver::next_event`] returns `None`.
    pub async fn run(mut self) -> Result<M::State, DriverError<D::Error>> {
        while !self.is_terminal() {
            let Some(event) = self.driver.next_event(&self.state).await else {
                break;
            };

            let mut handler = DriverEffectHandler(&mut self.driver);
            drive_bounded_async::<M, _>(
                &mut self.state,
                &mut self.ctx,
                self.max_effect_steps,
                event,
                &mut handler,
            )
            .await?;
        }

        Ok(self.state)
    }
}

impl<M, D> IntoFuture for Actor<M, D>
where
    M: Machine + 'static,
    M::State: Send + 'static,
    M::Ctx: Send + 'static,
    M::Event: Send + 'static,
    M::Effect: Send + 'static,
    D: Driver<M> + Send + 'static,
    D::Error: Send + 'static,
{
    type Output = Result<M::State, DriverError<D::Error>>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}

/// Zero-dependency reconciliation driver for Kubernetes-style control loops
/// (`Observe -> Verified Transition -> Act`).
///
/// Wraps a standalone [`Actor`] and adds a bounded `observe` / `handle_effect` loop with
/// `max_effect_steps` protection against runaway effect cycles.
pub struct ReconcileDriver<M: Machine> {
    actor: Actor<M>,
}

impl<M: Machine> ReconcileDriver<M> {
    /// Creates a new reconciliation driver initialized at `initial_state` with context `ctx`.
    ///
    /// Defaults `max_effect_steps` to [`DEFAULT_MAX_EFFECT_STEPS`] (`1_000`).
    pub fn new(initial_state: M::State, ctx: M::Ctx) -> Self {
        Self {
            actor: Actor::standalone(initial_state, ctx),
        }
    }

    /// Configures the maximum number of effect-triggered follow-up events permitted
    /// within a single reconciliation cycle.
    pub fn with_max_effect_steps(mut self, max_effect_steps: usize) -> Self {
        self.actor = self.actor.with_max_effect_steps(max_effect_steps);
        self
    }

    /// Returns a reference to the current machine state.
    pub fn state(&self) -> &M::State {
        self.actor.state()
    }

    /// Returns a mutable reference to the current machine state.
    pub fn state_mut(&mut self) -> &mut M::State {
        self.actor.state_mut()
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
        let (transitions, effects_handled) = drive_bounded_sync::<M, _, Infallible, _>(
            &mut self.actor.state,
            &self.actor.ctx,
            self.actor.max_effect_steps,
            event,
            |effect| Ok(handle_effect(effect)),
        )?;

        Ok(ReconcileOutcome::Reconciled {
            transitions,
            effects_handled,
        })
    }
}
