use core::convert::Infallible;
use core::fmt;
use core::future::{Future, IntoFuture};
use core::pin::Pin;
use std::collections::VecDeque;

use crate::{HasPhase, Machine, MachinePhase};

use super::{
    ClosureEffectHandler, DEFAULT_MAX_EFFECT_STEPS, Driver, DriverEffectHandler, DriverError,
    drive_bounded_async, drive_bounded_sync,
};

/// Result of applying a single event to an [`Actor`] via [`Actor::step`].
///
/// Explicitly distinguishes an accepted transition (`accepted == true`, even when
/// `effects` is empty) from a rejected transition (`accepted == false`, where
/// [`Machine::transition`] returned `None` and the actor's state was left untouched).
pub struct StepOutcome<M: Machine> {
    /// `true` if [`Machine::transition`] returned `Some((next, effects))`,
    /// `false` if it returned `None` (event rejected / ignored).
    pub accepted: bool,
    /// Effects emitted by the transition (always empty when `accepted` is `false`).
    pub effects: Vec<M::Effect>,
}

impl<M: Machine> Clone for StepOutcome<M> {
    fn clone(&self) -> Self {
        Self {
            accepted: self.accepted,
            effects: self.effects.clone(),
        }
    }
}

impl<M: Machine> PartialEq for StepOutcome<M>
where
    M::Effect: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.accepted == other.accepted && self.effects == other.effects
    }
}

impl<M: Machine> Eq for StepOutcome<M> where M::Effect: Eq {}

impl<M: Machine> fmt::Debug for StepOutcome<M>
where
    M::Effect: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepOutcome")
            .field("accepted", &self.accepted)
            .field("effects", &self.effects)
            .finish()
    }
}

/// A live state-machine actor pairing a verified [`Machine`] with a [`Driver`] (or standalone `()`).
///
/// - Use [`Actor::new(init, ctx, driver)`](Actor::new) to pair a [`Machine`] with an
///   `impl Driver<M>`. `Actor<M, D>` implements [`core::future::IntoFuture`], so you can
///   `.await` it directly or spawn it onto any async runtime (`tokio::spawn(actor.into_future())`)
///   with zero hidden spawning.
/// - Use [`Actor::standalone(init, ctx)`](Actor::standalone) for synchronous or single-event
///   driving (`step`, `drive`, `try_drive`, `run_async`).
pub struct Actor<M: Machine, D = ()> {
    pub(super) state: M::State,
    pub(super) ctx: M::Ctx,
    driver: D,
    pub(super) pending_effects: VecDeque<M::Effect>,
    pub(super) pending_events: VecDeque<M::Event>,
    pub(super) max_effect_steps: usize,
}

impl<M: Machine, D> fmt::Debug for Actor<M, D>
where
    M::State: fmt::Debug,
    M::Ctx: fmt::Debug,
    D: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Actor")
            .field("state", &self.state)
            .field("ctx", &self.ctx)
            .field("driver", &self.driver)
            .field("pending_effects_len", &self.pending_effects.len())
            .field("pending_events_len", &self.pending_events.len())
            .field("max_effect_steps", &self.max_effect_steps)
            .finish()
    }
}

impl<M: Machine, D> Actor<M, D> {
    /// Returns a reference to the current machine state.
    pub fn state(&self) -> &M::State {
        &self.state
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

    /// Returns the queue of emitted effects that have not yet started executing.
    ///
    /// Effects are enqueued right after [`Driver::on_commit`] succeeds and the
    /// actor's state advances. Each effect is popped from the front immediately
    /// before [`Driver::handle`] is called: the in-flight effect currently being
    /// awaited is owned by `driver.handle`, while all remaining queued effects
    /// stay in `pending_effects()` and are automatically drained on the next
    /// [`Actor::run`] (or [`Actor::run_async`]) call.
    pub fn pending_effects(&self) -> &VecDeque<M::Effect> {
        &self.pending_effects
    }

    /// Returns the queue of follow-up or uncommitted events waiting to be processed.
    ///
    /// Follow-up events returned by [`Driver::handle`] are pushed onto this queue
    /// immediately, and any event whose [`Driver::on_commit`] call fails or is
    /// cancelled stays at the front of this queue. If a subsequent effect fails,
    /// `on_commit` fails, or [`Actor::run`] is cancelled mid-batch, all queued
    /// events remain in `pending_events()` and are processed on the next
    /// [`Actor::run`] (or [`Actor::run_async`]) call.
    pub fn pending_events(&self) -> &VecDeque<M::Event> {
        &self.pending_events
    }
}

impl<M: Machine> Actor<M, ()> {
    /// Creates a standalone actor (without an attached [`Driver`]) for synchronous or
    /// single-event driving (`step`, `drive`, `try_drive`, `run_async`).
    pub fn standalone(state: M::State, ctx: M::Ctx) -> Self {
        Self {
            state,
            ctx,
            driver: (),
            pending_effects: VecDeque::new(),
            pending_events: VecDeque::new(),
            max_effect_steps: DEFAULT_MAX_EFFECT_STEPS,
        }
    }

    /// Applies a single event, advances the internal state if accepted, and returns a
    /// [`StepOutcome`] explicitly reporting whether the transition was accepted.
    ///
    /// When [`Machine::transition`] returns `None`, `self.state` is left untouched in place
    /// and `StepOutcome { accepted: false, effects: Vec::new() }` is returned.
    pub fn step(&mut self, event: &M::Event) -> StepOutcome<M> {
        match M::transition(&self.state, event, &self.ctx) {
            Some((next, effects)) => {
                self.state = next;
                StepOutcome {
                    accepted: true,
                    effects,
                }
            }
            None => StepOutcome {
                accepted: false,
                effects: Vec::new(),
            },
        }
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
    ///
    /// State advances *before* effects execute. If `handle_effect` returns `Err(e)`,
    /// remaining effects from that transition and any queued follow-ups are halted and
    /// `Err(DriverError::Driver(e))` is returned with the actor in the post-transition state.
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
    ///
    /// State advances *before* effects execute. If `handle_effect` returns `Err(e)`,
    /// remaining effects from that transition and any queued follow-ups are halted and
    /// `Err(DriverError::Driver(e))` is returned with the actor in the post-transition state.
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
            &mut self.pending_effects,
            &mut self.pending_events,
            self.max_effect_steps,
            Some(event),
            &mut handler,
        )
        .await
    }
}

impl<M: Machine, D: Driver<M>> Actor<M, D> {
    /// Creates a new actor pairing a verified [`Machine`] (initialized at `state` with
    /// read-only context `ctx`) with an unverified [`Driver`].
    pub fn new(state: M::State, ctx: M::Ctx, driver: D) -> Self {
        Self {
            state,
            ctx,
            driver,
            pending_effects: VecDeque::new(),
            pending_events: VecDeque::new(),
            max_effect_steps: DEFAULT_MAX_EFFECT_STEPS,
        }
    }

    /// Drives the actor loop until the machine reaches a terminal state or
    /// [`Driver::next_event`] returns `None`.
    ///
    /// Takes `&mut self` so that if [`Driver::on_commit`] or [`Driver::handle`]
    /// returns an error, the future is cancelled, or `max_effect_steps` is
    /// exceeded, the actor's state, driver, [`Self::pending_effects`], and
    /// [`Self::pending_events`] stay intact for inspection or recovery:
    ///
    /// - Any unstarted effects or follow-up/uncommitted events left in
    ///   [`Self::pending_effects`] / [`Self::pending_events`] from an earlier
    ///   cancelled or errored `run()` are drained first before polling
    ///   [`Driver::next_event`].
    /// - For each accepted transition, [`Driver::on_commit`] is awaited **before**
    ///   advancing `self.state` or queuing effects; if `on_commit` returns `Err`
    ///   (or is cancelled), `self.state` is untouched, the triggering event stays
    ///   at the front of [`Self::pending_events`], and [`DriverError::Commit`] is
    ///   returned.
    /// - Each effect is popped right before [`Driver::handle`] runs, so the
    ///   in-flight effect is owned by `driver.handle` while all subsequent
    ///   unstarted effects remain in [`Self::pending_effects`] and all
    ///   already-received follow-up events remain in [`Self::pending_events`].
    pub async fn run(&mut self) -> Result<&M::State, DriverError<D::Error>> {
        if !self.pending_effects.is_empty() || !self.pending_events.is_empty() {
            let mut handler = DriverEffectHandler(&mut self.driver);
            drive_bounded_async::<M, _>(
                &mut self.state,
                &mut self.ctx,
                &mut self.pending_effects,
                &mut self.pending_events,
                self.max_effect_steps,
                None,
                &mut handler,
            )
            .await?;
        }

        while !self.is_terminal() {
            let Some(event) = self.driver.next_event(&self.state).await else {
                break;
            };

            let mut handler = DriverEffectHandler(&mut self.driver);
            drive_bounded_async::<M, _>(
                &mut self.state,
                &mut self.ctx,
                &mut self.pending_effects,
                &mut self.pending_events,
                self.max_effect_steps,
                Some(event),
                &mut handler,
            )
            .await?;
        }

        Ok(&self.state)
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

    fn into_future(mut self) -> Self::IntoFuture {
        Box::pin(async move {
            self.run().await?;
            Ok(self.state)
        })
    }
}
