use core::future::Future;
use std::time::Duration;

use tokio::sync::mpsc::Receiver;

use crate::{Actor, DriverError, Machine};

use super::{AsyncEffectHandler, drive_bounded_async};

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

type TickFactory<E> = Box<dyn FnMut() -> E + Send>;

/// Async Tokio driver for a verified [`Machine`] with optional periodic tick events.
pub struct TokioDriver<M: Machine> {
    actor: Actor<M>,
    tick: Option<(Duration, TickFactory<M::Event>)>,
}

impl<M: Machine> TokioDriver<M> {
    /// Creates a new Tokio driver initialized at `state` with read-only context `ctx`.
    pub fn new(state: M::State, ctx: M::Ctx) -> Self {
        Self {
            actor: Actor::standalone(state, ctx),
            tick: None,
        }
    }

    /// Returns a reference to the current machine state.
    pub fn state(&self) -> &M::State {
        self.actor.state()
    }

    /// Configures the maximum number of effect-triggered follow-up events permitted
    /// per incoming event before returning [`DriverError::MaxEffectStepsExceeded`].
    ///
    /// Defaults to [`crate::driver::DEFAULT_MAX_EFFECT_STEPS`] (`1_000`).
    pub fn with_max_effect_steps(mut self, max_effect_steps: usize) -> Self {
        self.actor = self.actor.with_max_effect_steps(max_effect_steps);
        self
    }

    /// Configures a periodic tick event emitted every `interval`.
    ///
    /// The first tick fires after `interval` elapses (the immediate first Tokio
    /// interval tick is skipped).
    pub fn on_tick<F>(mut self, interval: Duration, make_event: F) -> Self
    where
        F: FnMut() -> M::Event + Send + 'static,
    {
        assert!(
            !interval.is_zero(),
            "TokioDriver::on_tick interval must be non-zero"
        );
        self.tick = Some((interval, Box::new(make_event)));
        self
    }

    /// Runs the machine as an `.await`-able future driven by `rx` (and optional `on_tick`).
    ///
    /// Exits cleanly with `Ok(final_state)` when the machine reaches a terminal state
    /// or when `rx` closes. State advances *before* effects execute; if `handle_effect`
    /// returns `Err(e)`, remaining effects from that transition are halted and
    /// `Err(DriverError::Driver(e))` is returned.
    pub async fn run<E, F, Fut>(
        mut self,
        mut rx: Receiver<M::Event>,
        mut handle_effect: F,
    ) -> Result<M::State, DriverError<E>>
    where
        F: FnMut(M::Effect) -> Fut,
        Fut: Future<Output = Result<Vec<M::Event>, E>>,
    {
        if self.actor.is_terminal() {
            return Ok(self.actor.into_state());
        }

        if let Some((dur, mut make_event)) = self.tick.take() {
            let mut interval = tokio::time::interval(dur);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip the immediate first tick so the first event fires after `dur`.
            interval.tick().await;

            while !self.actor.is_terminal() {
                let event = tokio::select! {
                    maybe_ev = rx.recv() => match maybe_ev {
                        Some(ev) => ev,
                        None => break,
                    },
                    _ = interval.tick() => make_event(),
                };
                self.drive_event(event, &mut handle_effect).await?;
            }
        } else {
            while !self.actor.is_terminal() {
                let Some(event) = rx.recv().await else {
                    break;
                };
                self.drive_event(event, &mut handle_effect).await?;
            }
        }

        Ok(self.actor.into_state())
    }

    async fn drive_event<E, F, Fut>(
        &mut self,
        event: M::Event,
        handle_effect: &mut F,
    ) -> Result<(), DriverError<E>>
    where
        F: FnMut(M::Effect) -> Fut,
        Fut: Future<Output = Result<Vec<M::Event>, E>>,
    {
        let mut handler = ClosureEffectHandler(handle_effect);
        drive_bounded_async::<M, _>(
            &mut self.actor.state,
            &mut self.actor.ctx,
            &mut self.actor.pending_effects,
            &mut self.actor.pending_events,
            self.actor.max_effect_steps,
            Some(event),
            &mut handler,
        )
        .await
    }
}
